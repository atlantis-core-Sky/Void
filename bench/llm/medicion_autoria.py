#!/usr/bin/env python3
# void v198: medicion local de autoria compacta.
# Amplia v196 (64 tareas/92 errores/28
# capacidades, subconjunto exacto abajo;
# v197 no toco autoria) a 70 tareas, 97
# errores y 32 capacidades con superficie
# de memoria cruda FORMA3: solape
# store64/store8, wrap ADD64X, dos ALLOC,
# push/pop desde memoria, borde store8 y
# disp8. Honesto: autor() acepta la
# superficie y diagnostica registros/
# paquete, pero NO hay tipos ni bounds
# internos que medir aqui; la contencion
# de corrida (fuera de ALLOC dentro de
# pagina/arena ok, puntero cero/antes de
# ALLOC: x86 SIGSEGV y WASM lee 0) vive en
# eco/verifica_v198_conformidad.py.
# Capacidades minimas de autor(): solo
# inserta REGISTRO/ARENA si el cuerpo los
# exige, nunca concede llaves de efecto.
# Sin caracteristicas nuevas.
# No es corrida de modelo externo: X07 sigue
# UNVERIFIED. Mide, reproducible y sin red:
# - superficie por tarea: bytes y tokens proxy
#   ceil(bytes/4) de la entrada compacta de
#   autor(), del JSON verboso equivalente (un
#   objeto por nodo, definicion v187 intacta) y
#   de un Python equivalente escrito a mano;
# - exito de primer intento de autor() sobre un
#   corpus curado (computo + efectos/capacidades
#   + prohibiciones), no pass@1 de ningun LLM;
# - errores sembrados: deteccion, causa,
#   sugerencia especifica, nodo_entrada y
#   reparacion guionizada tras el diagnostico
#   (la reparacion la escribe este archivo
#   siguiendo la sugerencia; no la genera un
#   modelo, no es pass@3).
# Las 6 tareas de computo conservan las ops de
# v187 byte a byte pa' continuidad del
# subconjunto (1223 contra 2517, ratio 0.4859),
# pero ya no se llaman t01..t06: esos bucles
# juguete NO resuelven las tareas del catalogo
# tareas.json y nombrarlos asi maquillaba. Su
# Python si se ejecuta y su salida se contrasta
# con un simulador minimo de las ops. El Python
# de efectos solo se compila (compile), no se
# ejecuta: equivalencia aproximada de superficie,
# declarada por tarea, sin semantica de llaves
# en Python que comparar.
import json
import os
import sys
sys.dont_write_bytecode = True
os.environ["PYTHONDONTWRITEBYTECODE"] = "1"

RAIZ = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(RAIZ, "ia"))
import void_ia as via  # noqa: E402

# (id, clase, id_v187 o None, ops, python,
#  equivalencia_python)
TAREAS = [
    ("c01_bucle_modular", "computo",
     "t01_secuencia_modular",
     [["CONST", 1, 0], ["CONST", 2, 1],
      ["LABEL", 1], ["CONST", 3, 1000],
      ["CMP", 1, 3], ["JAE", 2],
      ["CONST", 4, 97], ["MUL", 2, 4],
      ["CONST", 4, 1000003], ["MOD", 2, 4],
      ["CONST", 4, 1], ["ADD", 1, 4],
      ["JMP", 1], ["LABEL", 2],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "r2 = 1\n"
     "for r1 in range(1000):\n"
     "    r2 = r2 * 97 % 1000003\n"
     "print(r2)\n",
     "salida_verificada"),
    ("c02_suma_rango", "computo", "t02_primos",
     [["CONST", 1, 2], ["CONST", 2, 0],
      ["LABEL", 1], ["CONST", 3, 100],
      ["CMP", 1, 3], ["JAE", 2],
      ["ADD", 2, 1], ["CONST", 4, 1],
      ["ADD", 1, 4], ["JMP", 1],
      ["LABEL", 2], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(sum(range(2, 100)))\n",
     "salida_verificada"),
    ("c03_lcg_u64", "computo", "t03_orden_mediana",
     [["CONST", 1, 12345], ["CONST", 2, 0],
      ["LABEL", 1], ["CONST", 3, 999],
      ["CMP", 2, 3], ["JAE", 2],
      ["CONST", 4, 1103515245], ["MUL", 1, 4],
      ["CONST", 4, 12345], ["ADD", 1, 4],
      ["CONST", 4, 1], ["ADD", 2, 4],
      ["JMP", 1], ["LABEL", 2],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "r1 = 12345\n"
     "for r2 in range(999):\n"
     "    r1 = (r1 * 1103515245 + 12345)"
     " & (2**64 - 1)\n"
     "print(r1)\n",
     "salida_verificada"),
    ("c04_hash_modular", "computo",
     "t04_hash_doble_modular",
     [["CONST", 1, 0], ["CONST", 2, 0],
      ["LABEL", 1], ["CONST", 3, 500],
      ["CMP", 1, 3], ["JAE", 2],
      ["CONST", 4, 31], ["MUL", 2, 4],
      ["ADD", 2, 1], ["CONST", 4, 1000000007],
      ["MOD", 2, 4], ["CONST", 4, 1],
      ["ADD", 1, 4], ["JMP", 1],
      ["LABEL", 2], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "r2 = 0\n"
     "for r1 in range(500):\n"
     "    r2 = (r2 * 31 + r1) % 1000000007\n"
     "print(r2)\n",
     "salida_verificada"),
    ("c05_suma_576", "computo", "t05_matriz",
     [["CONST", 1, 0], ["CONST", 2, 0],
      ["LABEL", 1], ["CONST", 3, 576],
      ["CMP", 1, 3], ["JAE", 2],
      ["ADD", 2, 1], ["CONST", 4, 1],
      ["ADD", 1, 4], ["JMP", 1],
      ["LABEL", 2], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(sum(range(576)))\n",
     "salida_verificada"),
    ("c06_suma_118", "computo", "t06_mochila",
     [["CONST", 1, 0], ["CONST", 2, 0],
      ["LABEL", 1], ["CONST", 3, 118],
      ["CMP", 1, 3], ["JAE", 2],
      ["ADD", 2, 1], ["CONST", 4, 1],
      ["ADD", 1, 4], ["JMP", 1],
      ["LABEL", 2], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(sum(range(118)))\n",
     "salida_verificada"),
    ("e01_solo_exit_sin_capacidad", "efecto",
     None,
     [["EXIT", 0]],
     "raise SystemExit(0)\n",
     "aproximada_superficie"),
    ("e02_print_solo_registro", "efecto", None,
     [["CONST", 1, 42], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(42)\n",
     "aproximada_superficie"),
    ("e03_alloc_arena_y_registro", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 1, 7], ["STORE8", 0, 1],
      ["LOAD8", 2, 0], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "b = bytearray(64)\n"
     "b[0] = 7\n"
     "print(b[0])\n",
     "aproximada_superficie"),
    ("e04_archivo_leer", "efecto", None,
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 0],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "print(len(open('datos.bin', 'rb')"
     ".read()))\n",
     "aproximada_superficie"),
    ("e05_archivo_escribir", "efecto", None,
     [["LLAVE_ARCHIVO_ESCRIBIR"],
      ["ARCHIVO", 1, 1], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "open('salida.bin', 'wb').write(b'A')\n",
     "aproximada_superficie"),
    ("e06_red_escucha", "efecto", None,
     [["LLAVE_RED"], ["RED", 1, 0],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import socket\n"
     "s = socket.socket()\n"
     "s.bind(('127.0.0.1', 0))\n"
     "s.listen()\n"
     "print(s.getsockname()[1])\n",
     "aproximada_superficie"),
    ("e07_tiempo_ahora", "efecto", None,
     [["LLAVE_TIEMPO"], ["TIEMPO", 1, 0],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import time\n"
     "print(int(time.monotonic() * 1000))\n",
     "aproximada_superficie"),
    ("e08_azar_con_arena", "efecto", None,
     [["LLAVE_AZAR"], ["CONST", 6, 64],
      ["ALLOC", 0, 6], ["AZAR", 1, 896],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import os\n"
     "print(len(os.urandom(7)))\n",
     "aproximada_superficie"),
    ("e09_readfile", "efecto", None,
     [["LLAVE_DISCO_LEER"], ["READFILE", 1, 2],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import sys\n"
     "datos = open(sys.argv[1], 'rb').read()\n"
     "print(len(datos))\n",
     "aproximada_superficie"),
    ("e10_writefile", "efecto", None,
     [["LLAVE_DISCO_ESCRIBIR"],
      ["CONST", 6, 8], ["ALLOC", 0, 6],
      ["CONST", 1, 65], ["STORE8", 0, 1],
      ["CONST", 3, 1], ["WRITEFILE", 0, 3],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import sys\n"
     "open(sys.argv[1], 'wb').write(b'A')\n",
     "aproximada_superficie"),
    ("e11_prohibiciones", "efecto", None,
     [["SIN_DISCO"], ["SIN_RED_ENVIAR"],
      ["SIN_AZAR"], ["CONST", 1, 1],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "print(1)\n",
     "sin_equivalente_declarativo"),
    ("e12_hilo", "efecto", None,
     [["LLAVE_HILO"], ["HILO", 0, 16],
      ["LABEL", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import threading\n"
     "t = threading.Thread(target=lambda: None)\n"
     "t.start()\n"
     "t.join()\n",
     "aproximada_superficie"),
    ("e13_red6_escucha", "efecto", None,
     [["LLAVE_RED6"], ["RED6", 1, 0],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import socket\n"
     "s = socket.socket(socket.AF_INET6)\n"
     "s.bind(('::1', 0))\n"
     "s.listen()\n"
     "print(s.getsockname()[1])\n",
     "aproximada_superficie"),
    ("e14_externa_destino_clavado", "efecto", None,
     [["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["CONST", 6, 512], ["ALLOC", 0, 6],
      ["EXTERNA", 1, 0], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import socket\n"
     "s = socket.create_connection("
     "('127.0.0.1', 18489))\n"
     "print(s.fileno())\n",
     "aproximada_superficie"),
    ("e15_externa6_destino_clavado", "efecto", None,
     [["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["CONST", 6, 512], ["ALLOC", 0, 6],
      ["EXTERNA6", 1, 0], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import socket\n"
     "s = socket.create_connection("
     "('::1', 18489))\n"
     "print(s.fileno())\n",
     "aproximada_superficie"),
    ("e16_humano_aprueba", "efecto", None,
     [["HUMANO_APRUEBA"], ["CONST", 1, 1],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "print(1)\n",
     "sin_equivalente_declarativo"),
    ("e17_archivo_tamano", "efecto", None,
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 6],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import os\n"
     "print(os.path.getsize('datos.bin'))\n",
     "aproximada_superficie"),
    ("e18_memoria_store8x", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 1, 3], ["CONST", 5, 171],
      ["STORE8X", 5, 8], ["LOAD8X", 2, 8],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "b = bytearray(64)\n"
     "b[3] = 171\n"
     "print(b[3])\n",
     "aproximada_superficie"),
    ("e19_memoria_add64x", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 1, 0], ["CONST", 5, 40],
      ["STORE64X", 5, 200], ["CONST", 5, 2],
      ["ADD64X", 5, 200], ["LOAD64X", 2, 200],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import struct\n"
     "b = bytearray(64)\n"
     "struct.pack_into('<Q', b, 0, 42)\n"
     "print(struct.unpack_from('<Q', b, 0)[0])\n",
     "aproximada_superficie"),
    ("e20_push_pop", "efecto", None,
     [["CONST", 1, 42], ["PUSH", 1],
      ["CONST", 1, 0], ["POP", 2],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "pila = [42]\n"
     "print(pila.pop())\n",
     "aproximada_superficie"),
    ("e21_call_ret", "efecto", None,
     [["CALL", 1], ["CONST", 0, 0],
      ["EXIT", 0], ["LABEL", 1], ["RET"]],
     "def f():\n"
     "    return\n"
     "f()\n",
     "aproximada_superficie"),
    ("e22_load64_no_alineado", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 3, 578437695752307201],
      ["STORE64", 0, 3], ["MOV", 5, 0],
      ["CONST", 6, 1], ["ADD", 5, 6],
      ["LOAD64", 4, 5], ["PRINT", 4],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import struct\n"
     "b = bytearray(64)\n"
     "print(struct.unpack_from('<Q', b, 1)[0])\n",
     "aproximada_superficie"),
    ("c07_bits_desplaza", "computo", None,
     [["CONST", 1, 60], ["CONST", 2, 13],
      ["AND", 1, 2], ["CONST", 2, 3],
      ["SHL", 1, 2], ["CONST", 2, 2],
      ["SHR", 1, 2], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(((60 & 13) << 3) >> 2)\n",
     "salida_verificada"),
    ("c08_div_resta", "computo", None,
     [["CONST", 1, 100], ["CONST", 2, 7],
      ["DIV", 1, 2], ["CONST", 2, 2],
      ["SUB", 1, 2], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(100 // 7 - 2)\n",
     "salida_verificada"),
    ("c09_bucle_jnz", "computo", None,
     [["CONST", 1, 3], ["LABEL", 1],
      ["CONST", 2, 1], ["SUB", 1, 2],
      ["JNZ", 1, 1], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "r1 = 3\n"
     "while r1:\n"
     "    r1 -= 1\n"
     "print(r1)\n",
     "salida_verificada"),
    ("e23_vec_cero", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["VEC", 1, 0], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "b = bytearray(64)\n"
     "print(len(b))\n",
     "aproximada_superficie"),
    ("e24_ancho_detecta", "efecto", None,
     [["ANCHO", 1, 16], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import platform\n"
     "print(int('avx512' in "
     "platform.machine()))\n",
     "aproximada_superficie"),
    ("e25_store64_load64", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 3, 42], ["STORE64", 0, 3],
      ["LOAD64", 4, 0], ["PRINT", 4],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import struct\n"
     "b = bytearray(64)\n"
     "struct.pack_into('<Q', b, 0, 42)\n"
     "print(struct.unpack_from('<Q', b, 0)[0])\n",
     "aproximada_superficie"),
    ("e26_registro_explicito", "efecto", None,
     [["REGISTRO"], ["CONST", 1, 1],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "print(1)\n",
     "sin_equivalente_declarativo"),
    ("e27_arena_sin_print", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 0, 0], ["EXIT", 0]],
     "b = bytearray(64)\n",
     "aproximada_superficie"),
    ("e28_prohibiciones_sin_capacidad",
     "efecto", None,
     [["SIN_DISCO"], ["SIN_RED_ENVIAR"],
      ["SIN_AZAR"], ["EXIT", 0]],
     "raise SystemExit(0)\n",
     "sin_equivalente_declarativo"),
    ("c10_or_xor_mov", "computo", None,
     [["CONST", 1, 12], ["CONST", 2, 10],
      ["OR", 1, 2], ["CONST", 2, 5],
      ["XOR", 1, 2], ["MOV", 3, 1],
      ["PRINT", 3], ["CONST", 0, 0],
      ["EXIT", 0]],
     "print((12 | 10) ^ 5)\n",
     "salida_verificada"),
    ("c11_bucle_jz", "computo", None,
     [["CONST", 1, 4], ["LABEL", 1],
      ["CONST", 2, 1], ["SUB", 1, 2],
      ["JZ", 1, 2], ["JMP", 1],
      ["LABEL", 2], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "r1 = 4\n"
     "while r1:\n"
     "    r1 -= 1\n"
     "print(r1)\n",
     "salida_verificada"),
    ("e29_archivo_agregar", "efecto", None,
     [["LLAVE_ARCHIVO_ESCRIBIR"],
      ["ARCHIVO", 1, 8], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "open('salida.bin', 'ab').write(b'A')\n",
     "aproximada_superficie"),
    ("e30_archivo_candado", "efecto", None,
     [["LLAVE_ARCHIVO_ESCRIBIR"],
      ["ARCHIVO", 1, 12], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import fcntl\n"
     "print(fcntl.flock(3, fcntl.LOCK_EX))\n",
     "aproximada_superficie"),
    ("e31_memoria_disp_negativo", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 5, 4242], ["STORE64X", 5, 200],
      ["LOAD64X", 2, 200], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import struct\n"
     "b = bytearray(64)\n"
     "struct.pack_into('<Q', b, 16, 4242)\n"
     "print(struct.unpack_from('<Q', b, 16)[0])\n",
     "aproximada_superficie"),
    # v193: saltos con/sin signo (JB unsigned,
    # JL signed: 2^64-1 es -1), pread/pwrite,
    # RED acepta, TIEMPO pared, escala4 y
    # azar sin PRINT (minimo privilegio).
    ("c12_jb_sin_signo", "computo", None,
     [["CONST", 1, 5], ["CONST", 2, 9],
      ["CMP", 1, 2], ["JB", 1],
      ["CONST", 3, 0], ["JMP", 2],
      ["LABEL", 1], ["CONST", 3, 1],
      ["LABEL", 2], ["PRINT", 3],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(1 if 5 < 9 else 0)\n",
     "salida_verificada"),
    ("c13_jl_con_signo", "computo", None,
     [["CONST", 1, 18446744073709551615],
      ["CONST", 2, 1], ["CMP", 1, 2],
      ["JL", 1], ["CONST", 3, 0],
      ["JMP", 2], ["LABEL", 1],
      ["CONST", 3, 1], ["LABEL", 2],
      ["PRINT", 3], ["CONST", 0, 0],
      ["EXIT", 0]],
     "print(1 if -1 < 1 else 0)\n",
     "salida_verificada"),
    ("e32_archivo_pread", "efecto", None,
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 9],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import os\n"
     "print(len(os.pread(3, 16, 0)))\n",
     "aproximada_superficie"),
    ("e33_archivo_pwrite", "efecto", None,
     [["LLAVE_ARCHIVO_ESCRIBIR"],
      ["ARCHIVO", 1, 10], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import os\n"
     "print(os.pwrite(3, b'A', 0))\n",
     "aproximada_superficie"),
    ("e34_red_acepta", "efecto", None,
     [["LLAVE_RED"], ["RED", 1, 1],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import socket\n"
     "s = socket.socket()\n"
     "s.bind(('127.0.0.1', 0))\n"
     "s.listen()\n"
     "c, _ = s.accept()\n"
     "print(c.fileno())\n",
     "aproximada_superficie"),
    ("e35_tiempo_pared", "efecto", None,
     [["LLAVE_TIEMPO"], ["TIEMPO", 1, 6],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import time\n"
     "print(int(time.time()))\n",
     "aproximada_superficie"),
    ("e36_memoria_escala4", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 1, 2], ["CONST", 5, 99],
      ["STORE8X", 5, 136], ["LOAD8X", 2, 136],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "b = bytearray(64)\n"
     "b[8] = 99\n"
     "print(b[8])\n",
     "aproximada_superficie"),
    ("e37_azar_sin_print", "efecto", None,
     [["LLAVE_AZAR"], ["AZAR", 1, 896],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import os\n"
     "os.urandom(7)\n",
     "aproximada_superficie"),
    # v194: JAE/JGE/JNE, SHL/SHR/XOR,
    # tiempo monotono y azar con PRINT.
    ("c14_jae_igual", "computo", None,
     [["CONST", 1, 9], ["CONST", 2, 9],
      ["CMP", 1, 2], ["JAE", 1],
      ["CONST", 3, 0], ["JMP", 2],
      ["LABEL", 1], ["CONST", 3, 1],
      ["LABEL", 2], ["PRINT", 3],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(1 if 9 >= 9 else 0)\n",
     "salida_verificada"),
    ("c15_jge_con_signo", "computo", None,
     [["CONST", 1, 18446744073709551615],
      ["CONST", 2, 1], ["CMP", 1, 2],
      ["JGE", 1], ["CONST", 3, 0],
      ["JMP", 2], ["LABEL", 1],
      ["CONST", 3, 1], ["LABEL", 2],
      ["PRINT", 3], ["CONST", 0, 0],
      ["EXIT", 0]],
     "print(1 if -1 >= 1 else 0)\n",
     "salida_verificada"),
    ("c16_jne_distinto", "computo", None,
     [["CONST", 1, 3], ["CONST", 2, 4],
      ["CMP", 1, 2], ["JNE", 1],
      ["CONST", 3, 0], ["JMP", 2],
      ["LABEL", 1], ["CONST", 3, 1],
      ["LABEL", 2], ["PRINT", 3],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(1 if 3 != 4 else 0)\n",
     "salida_verificada"),
    ("c17_shl", "computo", None,
     [["CONST", 1, 3], ["CONST", 2, 4],
      ["SHL", 1, 2], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(3 << 4)\n", "salida_verificada"),
    ("c18_shr", "computo", None,
     [["CONST", 1, 256], ["CONST", 2, 4],
      ["SHR", 1, 2], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(256 >> 4)\n", "salida_verificada"),
    ("c19_xor", "computo", None,
     [["CONST", 1, 12], ["CONST", 2, 10],
      ["XOR", 1, 2], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(12 ^ 10)\n", "salida_verificada"),
    ("e38_tiempo_monotono", "efecto", None,
     [["LLAVE_TIEMPO"], ["TIEMPO", 1, 0],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import time\n"
     "print(int(time.monotonic()))\n",
     "aproximada_superficie"),
    ("e39_azar_con_print", "efecto", None,
     [["LLAVE_AZAR"], ["AZAR", 1, 896],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import os\n"
     "print(len(os.urandom(7)))\n",
     "aproximada_superficie"),
    # v196: fd por familia en superficie
    # (CIERRA b=5|fd<<4 en RED/RED6, b=3|fd<<4
    # en EXTERNA, b=4|fd<<4 en ARCHIVO;
    # PUERTO b=6|fd<<4) y limite TTL DNS.
    ("e40_red_cierra_fd", "efecto", None,
     [["LLAVE_RED"], ["RED", 1, 0],
      ["RED", 2, 21], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import socket\n"
     "s = socket.socket()\n"
     "s.bind(('127.0.0.1', 0))\n"
     "s.listen()\n"
     "s.close()\n"
     "print(0)\n",
     "aproximada_superficie"),
    ("e41_red_puerto_fd", "efecto", None,
     [["LLAVE_RED"], ["RED", 1, 0],
      ["RED", 2, 22], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import socket\n"
     "s = socket.socket()\n"
     "s.bind(('127.0.0.1', 0))\n"
     "s.listen()\n"
     "print(s.getsockname()[1])\n",
     "aproximada_superficie"),
    ("e42_externa_cierra_fd", "efecto", None,
     [["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["CONST", 6, 512], ["ALLOC", 0, 6],
      ["EXTERNA", 1, 0], ["EXTERNA", 2, 19],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import socket\n"
     "s = socket.create_connection("
     "('127.0.0.1', 18489))\n"
     "s.close()\n"
     "print(0)\n",
     "aproximada_superficie"),
    ("e43_archivo_cierra_fd", "efecto", None,
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 0],
      ["ARCHIVO", 2, 20], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "f = open('datos.bin', 'rb')\n"
     "f.close()\n"
     "print(0)\n",
     "aproximada_superficie"),
    ("e44_red6_cierra_fd", "efecto", None,
     [["LLAVE_RED6"], ["RED6", 1, 0],
      ["RED6", 2, 21], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "import socket\n"
     "s = socket.socket(socket.AF_INET6)\n"
     "s.bind(('::1', 0))\n"
     "s.listen()\n"
     "s.close()\n"
     "print(0)\n",
     "aproximada_superficie"),
    ("c20_ttl_limite", "computo", None,
     [["CONST", 1, 2147483647],
      ["CONST", 2, 2147483648],
      ["CMP", 1, 2], ["JB", 1],
      ["CONST", 3, 0], ["JMP", 2],
      ["LABEL", 1], ["CONST", 3, 1],
      ["LABEL", 2], ["PRINT", 3],
      ["CONST", 0, 0], ["EXIT", 0]],
     "print(1 if 2147483647 < 2147483648"
     " else 0)\n",
     "salida_verificada"),
    # v198: memoria cruda FORMA3 en superficie
    # (paquete indexado base0/indice1: 200 =
    # escala8 disp0, 1544 = escala1 disp3,
    # 204 = base4, 32264 = disp63, 4296 =
    # disp8). Python bytearray/struct es
    # aproximacion de superficie: Python si
    # tiene bounds y void FORMA3 no.
    ("e45_memoria_solapa64_8", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 1, 0],
      ["CONST", 5, 1234605616436508552],
      ["STORE64X", 5, 200], ["CONST", 5, 171],
      ["STORE8X", 5, 1544], ["LOAD64X", 2, 200],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import struct\n"
     "b = bytearray(64)\n"
     "struct.pack_into('<Q', b, 0, 0x1122334455667788)\n"
     "b[3] = 171\n"
     "print(struct.unpack_from('<Q', b, 0)[0])\n",
     "aproximada_superficie"),
    ("e46_memoria_add64x_wrap", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 1, 0],
      ["CONST", 5, 18446744073709551615],
      ["STORE64X", 5, 200], ["CONST", 5, 2],
      ["ADD64X", 5, 200], ["LOAD64X", 2, 200],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "print((2**64 - 1 + 2) % 2**64)\n",
     "aproximada_superficie"),
    ("e47_memoria_dos_allocs", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["ALLOC", 4, 6], ["CONST", 1, 0],
      ["CONST", 5, 10], ["STORE64X", 5, 200],
      ["CONST", 5, 20], ["STORE64X", 5, 204],
      ["LOAD64X", 2, 200], ["PRINT", 2],
      ["LOAD64X", 2, 204], ["PRINT", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "a = bytearray(64)\n"
     "b = bytearray(64)\n"
     "a[0] = 10\n"
     "b[0] = 20\n"
     "print(a[0])\n"
     "print(b[0])\n",
     "aproximada_superficie"),
    ("e48_memoria_push_pop", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 1, 0], ["CONST", 5, 33],
      ["STORE64X", 5, 200], ["LOAD64X", 2, 200],
      ["PUSH", 2], ["CONST", 2, 0], ["POP", 3],
      ["PRINT", 3], ["CONST", 0, 0],
      ["EXIT", 0]],
     "pila = [33]\n"
     "print(pila.pop())\n",
     "aproximada_superficie"),
    ("e49_memoria_store8_borde", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 1, 0], ["CONST", 5, 200],
      ["STORE8X", 5, 32264], ["LOAD8X", 2, 32264],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "b = bytearray(64)\n"
     "b[63] = 200\n"
     "print(b[63])\n",
     "aproximada_superficie"),
    ("e50_memoria_disp8", "efecto", None,
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["CONST", 1, 0], ["CONST", 5, 55],
      ["STORE64X", 5, 4296], ["LOAD64X", 2, 4296],
      ["PRINT", 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     "import struct\n"
     "b = bytearray(64)\n"
     "struct.pack_into('<Q', b, 8, 55)\n"
     "print(struct.unpack_from('<Q', b, 8)[0])\n",
     "aproximada_superficie"),
]

# Errores sembrados via autor(): (id, ops rotas,
# ops reparadas siguiendo la sugerencia,
# subcadena de causa esperada, nodo_entrada
# esperado; None = global sin nodo de entrada,
# "huella" = anclado al nodo huella insertado).
CASOS_AUTOR = [
    ("etiqueta_no_definida",
     [["JMP", 9], ["CONST", 0, 0], ["EXIT", 0]],
     [["LABEL", 9], ["CONST", 0, 0],
      ["EXIT", 0]],
     "etiqueta 9 no definida", 0),
    ("etiqueta_duplicada",
     [["LABEL", 1], ["LABEL", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     [["LABEL", 1], ["LABEL", 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "etiqueta 1 duplicada", 1),
    ("registro_fuera_de_rango",
     [["CONST", 8, 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     [["CONST", 7, 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "registro fuera de 0..7", 0),
    ("nombre_desconocido",
     [["CONTS", 1, 1], ["EXIT", 0]],
     [["CONST", 1, 1], ["EXIT", 0]],
     "nombre desconocido", 0),
    ("red_sin_llave",
     [["RED", 1, 0], ["CONST", 0, 0],
      ["EXIT", 0]],
     [["LLAVE_RED"], ["RED", 1, 0],
      ["CONST", 0, 0], ["EXIT", 0]],
     "sin llave: LLAVE_RED", 0),
    ("archivo_leer_sin_llave",
     [["ARCHIVO", 1, 0], ["CONST", 0, 0],
      ["EXIT", 0]],
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 0],
      ["CONST", 0, 0], ["EXIT", 0]],
     "leer sin LLAVE_ARCHIVO_LEER", 0),
    ("archivo_escribir_con_llave_leer",
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     [["LLAVE_ARCHIVO_ESCRIBIR"],
      ["ARCHIVO", 1, 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "escribir sin LLAVE_ARCHIVO_ESCRIBIR", 1),
    ("tiempo_sin_llave",
     [["TIEMPO", 1, 0], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     [["LLAVE_TIEMPO"], ["TIEMPO", 1, 0],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "sin llave: LLAVE_TIEMPO", 0),
    ("sin_disco_con_readfile",
     [["SIN_DISCO"], ["LLAVE_DISCO_LEER"],
      ["READFILE", 1, 2], ["CONST", 0, 0],
      ["EXIT", 0]],
     [["LLAVE_DISCO_LEER"], ["READFILE", 1, 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "SIN_DISCO con efecto disco/externa", 0),
    ("sin_red_enviar_con_red",
     [["SIN_RED_ENVIAR"], ["LLAVE_RED"],
      ["RED", 1, 0], ["CONST", 0, 0],
      ["EXIT", 0]],
     [["LLAVE_RED"], ["RED", 1, 0],
      ["CONST", 0, 0], ["EXIT", 0]],
     "SIN_RED_ENVIAR con red/externa", 0),
    ("sin_azar_con_azar",
     [["SIN_AZAR"], ["LLAVE_AZAR"],
      ["AZAR", 1, 896], ["CONST", 0, 0],
      ["EXIT", 0]],
     [["LLAVE_AZAR"], ["AZAR", 1, 896],
      ["CONST", 0, 0], ["EXIT", 0]],
     "SIN_AZAR con AZAR", 0),
    ("sin_exit",
     [["CONST", 1, 1], ["PRINT", 1]],
     [["CONST", 1, 1], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "FORMA=3 sin EXIT", "huella"),
    ("forma_imposible",
     {"forma": 9, "ops": [["EXIT", 0]]},
     {"forma": 3, "ops": [["EXIT", 0]]},
     "FORMA imposible: 9", None),
    ("operando_no_entero",
     [["CONST", 1, "x"], ["EXIT", 0]],
     [["CONST", 1, 1], ["EXIT", 0]],
     "a/b no enteros", 0),
    ("campo_b_ignorado",
     [["CONST", 1, 1], ["PRINT", 1, 5],
      ["CONST", 0, 0], ["EXIT", 0]],
     [["CONST", 1, 1], ["PRINT", 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     "campo b ignorado no cero", 1),
    ("presencia_con_operandos",
     [["REGISTRO", 1, 0], ["CONST", 1, 1],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     [["REGISTRO"], ["CONST", 1, 1],
      ["PRINT", 1], ["CONST", 0, 0],
      ["EXIT", 0]],
     "declaracion de presencia", 0),
    ("archivo_paquete_imposible",
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 13],
      ["CONST", 0, 0], ["EXIT", 0]],
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 0],
      ["CONST", 0, 0], ["EXIT", 0]],
     "paquete imposible", 1),
    ("azar_paquete_imposible",
     [["LLAVE_AZAR"], ["AZAR", 1, 8192],
      ["CONST", 0, 0], ["EXIT", 0]],
     [["LLAVE_AZAR"], ["AZAR", 1, 896],
      ["CONST", 0, 0], ["EXIT", 0]],
     "paquete imposible", 1),
    ("readfile_registros_iguales",
     [["LLAVE_DISCO_LEER"], ["READFILE", 1, 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     [["LLAVE_DISCO_LEER"], ["READFILE", 1, 2],
      ["CONST", 0, 0], ["EXIT", 0]],
     "registros distintos", 1),
    ("red6_sin_llave",
     [["RED6", 1, 0], ["CONST", 0, 0],
      ["EXIT", 0]],
     [["LLAVE_RED6"], ["RED6", 1, 0],
      ["CONST", 0, 0], ["EXIT", 0]],
     "sin llave: LLAVE_RED6", 0),
    ("externa_sin_llave",
     [["EXTERNA", 1, 0], ["CONST", 0, 0],
      ["EXIT", 0]],
     [["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["EXTERNA", 1, 0], ["CONST", 0, 0],
      ["EXIT", 0]],
     "sin llave: LLAVE_EXTERNA", 0),
    ("externa_destino_imposible",
     [["LLAVE_EXTERNA", 79409667113087, 0],
      ["CONST", 0, 0], ["EXIT", 0]],
     [["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["CONST", 0, 0], ["EXIT", 0]],
     "destino imposible", 0),
    ("externa_duplicada",
     [["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["CONST", 0, 0], ["EXIT", 0]],
     [["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["CONST", 0, 0], ["EXIT", 0]],
     "mas de una LLAVE_EXTERNA", 1),
    ("externa6_incompleta",
     [["LLAVE_EXTERNA6", 0, 1],
      ["CONST", 0, 0], ["EXIT", 0]],
     [["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["CONST", 0, 0], ["EXIT", 0]],
     "llave externa6 incompleta", 0),
    ("sin_red_enviar_con_red6",
     [["SIN_RED_ENVIAR"], ["LLAVE_RED6"],
      ["RED6", 1, 0], ["CONST", 0, 0],
      ["EXIT", 0]],
     [["LLAVE_RED6"], ["RED6", 1, 0],
      ["CONST", 0, 0], ["EXIT", 0]],
     "SIN_RED_ENVIAR con red/externa", 0),
    ("ops_vacia",
     [],
     [["EXIT", 0]],
     "ops vacia", None),
    ("ajeno_red_leer_forma3",
     [["LLAVE_RED_LEER"], ["EXIT", 0]],
     [["EXIT", 0]],
     "nodos ajenos en FORMA=3", 0),
    ("ajeno_presupuesto_forma3",
     [["PRESUPUESTO_MS", 1000, 0], ["EXIT", 0]],
     [["EXIT", 0]],
     "nodos ajenos en FORMA=3", 0),
    ("ajeno_n_forma3",
     [["N", 10, 0], ["EXIT", 0]],
     [["EXIT", 0]],
     "nodos ajenos en FORMA=3", 0),
    # v191: llaves de efecto que autor nunca
    # concede solo (minimo privilegio), paquetes
    # y entrada hostil del dict/lista.
    ("writefile_sin_llave",
     [["WRITEFILE", 0, 3], ["EXIT", 0]],
     [["LLAVE_DISCO_ESCRIBIR"],
      ["CONST", 6, 8], ["ALLOC", 0, 6],
      ["CONST", 3, 1], ["WRITEFILE", 0, 3],
      ["EXIT", 0]],
     "sin llave: LLAVE_DISCO_ESCRIBIR", 0),
    ("hilo_sin_llave",
     [["HILO", 0, 16], ["LABEL", 1],
      ["EXIT", 0]],
     [["LLAVE_HILO"], ["HILO", 0, 16],
      ["LABEL", 1], ["EXIT", 0]],
     "sin llave: LLAVE_HILO", 0),
    ("azar_sin_llave",
     [["AZAR", 1, 896], ["EXIT", 0]],
     [["LLAVE_AZAR"], ["AZAR", 1, 896],
      ["EXIT", 0]],
     "sin llave: LLAVE_AZAR", 0),
    ("readfile_sin_llave",
     [["READFILE", 1, 2], ["EXIT", 0]],
     [["LLAVE_DISCO_LEER"], ["READFILE", 1, 2],
      ["EXIT", 0]],
     "sin llave: LLAVE_DISCO_LEER", 0),
    ("archivo_sin_llave",
     [["ARCHIVO", 1, 4], ["EXIT", 0]],
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 4],
      ["EXIT", 0]],
     "sin llave de archivo", 0),
    ("ret_con_a",
     [["CALL", 1], ["EXIT", 0], ["LABEL", 1],
      ["RET", 5]],
     [["CALL", 1], ["EXIT", 0], ["LABEL", 1],
      ["RET"]],
     "campo a ignorado no cero", 3),
    ("etiqueta_enorme",
     [["LABEL", 1 << 63], ["EXIT", 0]],
     [["LABEL", 1], ["EXIT", 0]],
     "etiqueta pasa de 2^63-1", 0),
    ("jnz_etiqueta_no_definida",
     [["CONST", 1, 0], ["JNZ", 1, 9],
      ["EXIT", 0]],
     [["CONST", 1, 0], ["LABEL", 9],
      ["JNZ", 1, 9], ["EXIT", 0]],
     "etiqueta 9 no definida", 1),
    ("hilo_etiqueta_no_definida",
     [["LLAVE_HILO"], ["HILO", 0, 0],
      ["EXIT", 0]],
     [["LLAVE_HILO"], ["HILO", 0, 16],
      ["LABEL", 1], ["EXIT", 0]],
     "etiqueta 0 no definida", 1),
    ("paquete_indexado_imposible",
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["LOAD64X", 2, 32], ["EXIT", 0]],
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["LOAD64X", 2, 0], ["EXIT", 0]],
     "paquete indexado imposible", 2),
    ("vec_paquete_imposible",
     [["VEC", 1, 16], ["EXIT", 0]],
     [["VEC", 1, 0], ["EXIT", 0]],
     "paquete imposible", 0),
    ("ancho_zmm_sin_detecta",
     [["ANCHO", 1, 1], ["EXIT", 0]],
     [["ANCHO", 1, 16], ["ANCHO", 1, 1],
      ["EXIT", 0]],
     "zmm sin DETECTA antes", 0),
    ("red_paquete_imposible",
     [["LLAVE_RED"], ["RED", 1, 128],
      ["EXIT", 0]],
     [["LLAVE_RED"], ["RED", 1, 0],
      ["EXIT", 0]],
     "paquete imposible", 1),
    ("tiempo_paquete_imposible",
     [["LLAVE_TIEMPO"], ["TIEMPO", 1, 7],
      ["EXIT", 0]],
     [["LLAVE_TIEMPO"], ["TIEMPO", 1, 0],
      ["EXIT", 0]],
     "paquete imposible", 1),
    ("externa6_duplicada",
     [["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["EXIT", 0]],
     [["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["EXIT", 0]],
     "mas de una llave externa6", 1),
    ("externa6_imposible",
     [["LLAVE_EXTERNA6", 0, 0],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["EXIT", 0]],
     [["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["EXIT", 0]],
     "llave externa6 imposible", 0),
    ("dict_clave_desconocida",
     {"forma": 3, "ops": [["EXIT", 0]],
      "extra": 1},
     {"forma": 3, "ops": [["EXIT", 0]]},
     "clave desconocida en dict", None),
    ("dict_sin_ops",
     {"forma": 3},
     {"forma": 3, "ops": [["EXIT", 0]]},
     "falta ops en el dict", None),
    ("dict_forma_no_entera",
     {"forma": "3", "ops": [["EXIT", 0]]},
     {"forma": 3, "ops": [["EXIT", 0]]},
     "forma no es entero", None),
    ("dict_forma_no_calza",
     {"forma": 3,
      "ops": [["FORMA", 1], ["EXIT", 0]]},
     {"forma": 3, "ops": [["EXIT", 0]]},
     "no calza con FORMA=1", None),
    ("entrada_cuatro_campos",
     [["CONST", 1, 1, 1], ["EXIT", 0]],
     [["CONST", 1, 1], ["EXIT", 0]],
     "no es [nombre,a,b]", 0),
    ("operando_bool",
     [["CONST", 1, True], ["EXIT", 0]],
     [["CONST", 1, 1], ["EXIT", 0]],
     "a/b no enteros", 0),
    ("operando_fuera_u64",
     [["CONST", 1, 1 << 64], ["EXIT", 0]],
     [["CONST", 1, 1], ["EXIT", 0]],
     "a/b fuera de u64", 0),
    ("forma_con_b",
     [["FORMA", 3, 1], ["EXIT", 0]],
     [["FORMA", 3], ["EXIT", 0]],
     "FORMA con b no cero", 0),
    # v192: descriptor/archivo/red en superficie.
    ("archivo_sub_desconocida",
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 15],
      ["EXIT", 0]],
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 0],
      ["EXIT", 0]],
     "paquete imposible", 1),
    ("archivo_agregar_sin_llave",
     [["ARCHIVO", 1, 8], ["EXIT", 0]],
     [["LLAVE_ARCHIVO_ESCRIBIR"],
      ["ARCHIVO", 1, 8], ["EXIT", 0]],
     "escribir sin LLAVE_ARCHIVO_ESCRIBIR", 0),
    ("sin_disco_con_archivo",
     [["SIN_DISCO"], ["LLAVE_ARCHIVO_LEER"],
      ["ARCHIVO", 1, 0], ["EXIT", 0]],
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 0],
      ["EXIT", 0]],
     "SIN_DISCO con efecto disco/externa", 0),
    ("etiqueta_cero_salto",
     [["JMP", 0], ["EXIT", 0]],
     [["LABEL", 1], ["JMP", 1], ["EXIT", 0]],
     "etiqueta 0 no definida", 0),
    ("const_registro_igual_destino",
     [["CONST", 8, 42], ["EXIT", 0]],
     [["CONST", 7, 42], ["EXIT", 0]],
     "registro fuera de 0..7", 0),
    ("dict_ops_no_lista",
     {"forma": 3, "ops": "EXIT"},
     {"forma": 3, "ops": [["EXIT", 0]]},
     "ops no es lista", None),
    ("entrada_texto",
     ["EXIT"],
     [["EXIT", 0]],
     "no es [nombre,a,b]", 0),
    ("nombre_minuscula",
     [["const", 1, 1], ["EXIT", 0]],
     [["CONST", 1, 1], ["EXIT", 0]],
     "nombre no canonico", 0),
    # v193: canonico con espacios/no texto,
    # prohibiciones contra externa, paquetes
    # de red6/externa y llave equivocada.
    ("nombre_con_espacios",
     [[" CONST", 1, 1], ["EXIT", 0]],
     [["CONST", 1, 1], ["EXIT", 0]],
     "nombre no canonico", 0),
    ("nombre_no_texto",
     [[21, 1, 1], ["EXIT", 0]],
     [["CONST", 1, 1], ["EXIT", 0]],
     "nombre desconocido", 0),
    ("externa6b_duplicada",
     [["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["EXIT", 0]],
     [["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["EXIT", 0]],
     "mas de una llave externa6", 2),
    ("sin_red_enviar_con_externa",
     [["SIN_RED_ENVIAR"],
      ["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["EXTERNA", 1, 0], ["EXIT", 0]],
     [["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["EXTERNA", 1, 0], ["EXIT", 0]],
     "SIN_RED_ENVIAR con red/externa", 0),
    ("sin_disco_con_externa6",
     [["SIN_DISCO"], ["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["EXTERNA6", 1, 0], ["EXIT", 0]],
     [["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["EXTERNA6", 1, 0], ["EXIT", 0]],
     "SIN_DISCO con efecto disco/externa", 0),
    ("red6_paquete_imposible",
     [["LLAVE_RED6"], ["RED6", 1, 2],
      ["EXIT", 0]],
     [["LLAVE_RED6"], ["RED6", 1, 0],
      ["EXIT", 0]],
     "paquete imposible", 1),
    ("externa_paquete_imposible",
     [["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["EXTERNA", 1, 4], ["EXIT", 0]],
     [["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["EXTERNA", 1, 0], ["EXIT", 0]],
     "paquete imposible", 1),
    ("archivo_pread_con_llave_escribir",
     [["LLAVE_ARCHIVO_ESCRIBIR"],
      ["ARCHIVO", 1, 9], ["EXIT", 0]],
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 9],
      ["EXIT", 0]],
     "leer sin LLAVE_ARCHIVO_LEER", 1),
    ("jz_registro_fuera",
     [["JZ", 8, 1], ["LABEL", 1], ["EXIT", 0]],
     [["JZ", 0, 1], ["LABEL", 1], ["EXIT", 0]],
     "registro fuera de 0..7", 0),
    ("operando_negativo",
     [["CONST", 1, -1], ["EXIT", 0]],
     [["CONST", 1, 18446744073709551615],
      ["EXIT", 0]],
     "a/b fuera de u64", 0),
    # v194: prohibicion azar, etiqueta jz,
    # nombre con tab, subop archivo ajena.
    ("sin_azar_con_llave_azar",
     [["SIN_AZAR"], ["LLAVE_AZAR"],
      ["AZAR", 1, 896], ["EXIT", 0]],
     [["LLAVE_AZAR"], ["AZAR", 1, 896],
      ["EXIT", 0]],
     "SIN_AZAR con AZAR", 0),
    ("jz_etiqueta_no_definida",
     [["JZ", 0, 7], ["EXIT", 0]],
     [["LABEL", 7], ["JZ", 0, 7], ["EXIT", 0]],
     "etiqueta 7 no definida", 0),
    ("nombre_con_tab",
     [["CONST\t", 1, 1], ["EXIT", 0]],
     [["CONST", 1, 1], ["EXIT", 0]],
     "nombre no canonico", 0),
    ("archivo_sub_ajena",
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 99],
      ["EXIT", 0]],
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 0],
      ["EXIT", 0]],
     "escribir sin LLAVE_ARCHIVO_ESCRIBIR", 1),
    # v196: cerrar fd sin su llave por
    # familia y ESPERA imposible en RED6
    # (poll/epoll no existen en esa familia).
    ("red_cierra_sin_llave",
     [["RED", 1, 21], ["EXIT", 0]],
     [["LLAVE_RED"], ["RED", 1, 0],
      ["RED", 2, 21], ["EXIT", 0]],
     "sin llave: LLAVE_RED", 0),
    ("externa_cierra_sin_llave",
     [["EXTERNA", 1, 19], ["EXIT", 0]],
     [["LLAVE_EXTERNA", 79409667113087,
       386354534144],
      ["CONST", 6, 512], ["ALLOC", 0, 6],
      ["EXTERNA", 1, 0], ["EXTERNA", 2, 19],
      ["EXIT", 0]],
     "sin llave: LLAVE_EXTERNA", 0),
    ("externa6_cierra_sin_llaves",
     [["EXTERNA6", 1, 19], ["EXIT", 0]],
     [["LLAVE_EXTERNA6", 0, 1],
      ["LLAVE_EXTERNA6B", 268857822431289, 89],
      ["CONST", 6, 512], ["ALLOC", 0, 6],
      ["EXTERNA6", 1, 0], ["EXTERNA6", 2, 19],
      ["EXIT", 0]],
     "sin llave: LLAVE_EXTERNA6", 0),
    ("archivo_cierra_sin_llave",
     [["ARCHIVO", 1, 20], ["EXIT", 0]],
     [["LLAVE_ARCHIVO_LEER"], ["ARCHIVO", 1, 0],
      ["ARCHIVO", 2, 20], ["EXIT", 0]],
     "sin llave de archivo", 0),
    ("red6_espera_imposible",
     [["LLAVE_RED6"], ["RED6", 1, 7],
      ["EXIT", 0]],
     [["LLAVE_RED6"], ["RED6", 1, 0],
      ["EXIT", 0]],
     "paquete imposible", 1),
    # v198: memoria cruda, registro fuera de
    # rango y paquete indexado imposible. Ojo:
    # un desplazamiento fuera del ALLOC no es
    # error de autor(): no hay bounds internos.
    ("alloc_registro_fuera_v198",
     [["ALLOC", 8, 6], ["EXIT", 0]],
     [["CONST", 6, 64], ["ALLOC", 0, 6],
      ["EXIT", 0]],
     "registro fuera de 0..7", 0),
    ("load64x_registro_fuera_v198",
     [["LOAD64X", 8, 200], ["EXIT", 0]],
     [["LOAD64X", 2, 200], ["EXIT", 0]],
     "registro fuera de 0..7", 0),
    ("store8x_registro_fuera_v198",
     [["STORE8X", 8, 8], ["EXIT", 0]],
     [["STORE8X", 5, 8], ["EXIT", 0]],
     "registro fuera de 0..7", 0),
    ("push_registro_fuera_v198",
     [["PUSH", 8], ["EXIT", 0]],
     [["PUSH", 2], ["EXIT", 0]],
     "registro fuera de 0..7", 0),
    ("store64x_paquete_imposible_v198",
     [["STORE64X", 5, 32], ["EXIT", 0]],
     [["STORE64X", 5, 200], ["EXIT", 0]],
     "paquete indexado imposible", 0),
]

SUGERENCIA_GENERICA = "revisa ese nodo contra"


def tokens_proxy(n_bytes):
    # Mismo estimador burdo declarado del
    # PROTOCOLO: ceil(bytes/4). No es el
    # tokenizador de ningun modelo y nunca
    # ordena lenguajes por si solo.
    return (n_bytes + 3) // 4


def simula(ops):
    """Salida PRINT de las ops de computo.

    Subconjunto exacto del corpus c01..c06 con
    aritmetica u64; no es un interprete void.
    """
    regs = [0] * 8
    etiquetas = {o[1]: i for i, o in enumerate(ops)
                 if o[0] == "LABEL"}
    salida = []
    pc = 0
    pasos = 0
    cmp_par = (0, 0)
    while pc < len(ops):
        pasos += 1
        assert pasos < 100000, "simulador no para"
        op = ops[pc]
        nombre = op[0]
        a = op[1] if len(op) > 1 else 0
        b = op[2] if len(op) > 2 else 0
        pc += 1
        if nombre == "CONST":
            regs[a] = b & 0xFFFFFFFFFFFFFFFF
        elif nombre == "ADD":
            regs[a] = (regs[a] + regs[b]) \
                & 0xFFFFFFFFFFFFFFFF
        elif nombre == "MUL":
            regs[a] = (regs[a] * regs[b]) \
                & 0xFFFFFFFFFFFFFFFF
        elif nombre == "MOD":
            regs[a] %= regs[b]
        elif nombre == "SUB":
            regs[a] = (regs[a] - regs[b]) \
                & 0xFFFFFFFFFFFFFFFF
        elif nombre == "DIV":
            regs[a] //= regs[b]
        elif nombre == "AND":
            regs[a] &= regs[b]
        elif nombre == "OR":
            regs[a] |= regs[b]
        elif nombre == "XOR":
            regs[a] ^= regs[b]
        elif nombre == "SHL":
            regs[a] = (regs[a] << regs[b]) \
                & 0xFFFFFFFFFFFFFFFF
        elif nombre == "SHR":
            regs[a] >>= regs[b]
        elif nombre == "MOV":
            regs[a] = regs[b]
        elif nombre == "CMP":
            cmp_par = (regs[a], regs[b])
        elif nombre in ("JEQ", "JNE", "JB",
                        "JAE", "JL", "JGE"):
            x, y = cmp_par
            con_signo = lambda v: v - (1 << 64) \
                if v >= (1 << 63) else v
            salta = {
                "JEQ": x == y, "JNE": x != y,
                "JB": x < y, "JAE": x >= y,
                "JL": con_signo(x) < con_signo(y),
                "JGE": con_signo(x)
                >= con_signo(y)}[nombre]
            if salta:
                pc = etiquetas[a]
        elif nombre == "JZ":
            if regs[a] == 0:
                pc = etiquetas[b]
        elif nombre == "JNZ":
            if regs[a] != 0:
                pc = etiquetas[b]
        elif nombre == "JMP":
            pc = etiquetas[a]
        elif nombre == "LABEL":
            pass
        elif nombre == "PRINT":
            salida.append(str(regs[a]))
        elif nombre == "EXIT":
            break
        else:
            raise AssertionError(
                f"simulador sin {nombre}")
    return salida


def corre_python(codigo):
    salida = []
    entorno = {"__builtins__": {
        "print": lambda x: salida.append(str(x)),
        "range": range, "sum": sum}}
    exec(compile(codigo, "<medicion>", "exec"),
         entorno)
    return salida


def _totales(filas):
    t = {k: sum(f[k] for f in filas) for k in (
        "bytes_compacto", "bytes_verboso",
        "bytes_python", "bytes_signos",
        "tokens_proxy_compacto",
        "tokens_proxy_verboso",
        "tokens_proxy_python",
        "tokens_proxy_signos")}
    t["tareas"] = len(filas)
    t["razon_compacto_verboso"] = round(
        t["bytes_compacto"] / t["bytes_verboso"], 4)
    t["razon_compacto_python"] = round(
        t["bytes_compacto"] / t["bytes_python"], 4)
    t["razon_verboso_python"] = round(
        t["bytes_verboso"] / t["bytes_python"], 4)
    return t


def _fila_error(caso, via_nombre, diagnosticos,
                causa_esperada, nodo_esperado,
                reparacion_valida):
    # El diagnostico que manda es el primero que
    # trae la causa sembrada; puede haber otros
    # en cascada (p.ej. huella tras parseo).
    elegido = next(
        (d for d in diagnosticos
         if causa_esperada in d["causa"]), None)
    if elegido is None:
        nodo_correcto = False
    elif nodo_esperado == "huella":
        nodo_correcto = (
            elegido["nodo"] is not None
            and elegido.get("nodo_entrada") is None)
    elif via_nombre == "signos":
        nodo_correcto = elegido["nodo"] \
            == nodo_esperado
    else:
        nodo_correcto = elegido.get("nodo_entrada") \
            == nodo_esperado
    bytes_diag = len(json.dumps(
        diagnosticos, ensure_ascii=False,
        separators=(",", ":")).encode("utf-8"))
    return {
        "caso": caso,
        "via": via_nombre,
        "detectado": bool(diagnosticos),
        "causa_esperada": causa_esperada,
        "causa_encontrada": elegido is not None,
        "sugerencia": elegido["sugerencia"]
        if elegido else None,
        "sugerencia_especifica": bool(elegido)
        and not elegido["sugerencia"].startswith(
            SUGERENCIA_GENERICA),
        "nodo": elegido["nodo"] if elegido else None,
        "nodo_entrada": elegido.get("nodo_entrada")
        if elegido else None,
        "nodo_esperado": nodo_esperado,
        "nodo_correcto": nodo_correcto,
        "diagnosticos": len(diagnosticos),
        "bytes_diagnostico": bytes_diag,
        "tokens_proxy_diagnostico":
            tokens_proxy(bytes_diag),
        "reparacion_valida": reparacion_valida,
        "intentos_hasta_valido":
            2 if reparacion_valida else None,
    }


def _capacidades_minimas():
    """Minimo privilegio de autor(), medido.

    (caso, ops, valido, capacidades exactas,
    prohibiciones exactas, ajustes que deben
    estar, ajustes que no deben estar). La
    regla: autor solo inserta REGISTRO si hay
    PRINT y ARENA si hay ALLOC, no duplica lo
    declarado y nunca concede llaves de
    efecto (RED/ARCHIVO/TIEMPO/AZAR/HILO/
    EXTERNA/disco): sin llave declarada el
    programa falla y la llave no aparece en
    capacidades ni en ajustes.
    """
    casos = [
        ("exit_solo_sin_capacidad",
         [["EXIT", 0]], True, [], [], [],
         ["REGISTRO insertado", "ARENA insertada"]),
        ("print_solo_registro",
         [["CONST", 1, 42], ["PRINT", 1],
          ["EXIT", 0]], True, ["REGISTRO"], [],
         ["REGISTRO insertado"],
         ["ARENA insertada"]),
        ("alloc_solo_arena",
         [["CONST", 6, 64], ["ALLOC", 0, 6],
          ["EXIT", 0]], True, ["ARENA"], [],
         ["ARENA insertada"],
         ["REGISTRO insertado"]),
        ("alloc_y_print_ambas",
         [["CONST", 6, 64], ["ALLOC", 0, 6],
          ["CONST", 1, 7], ["PRINT", 1],
          ["EXIT", 0]], True,
         ["ARENA", "REGISTRO"], [],
         ["REGISTRO insertado", "ARENA insertada"],
         []),
        ("registro_explicito_no_duplica",
         [["REGISTRO"], ["CONST", 1, 1],
          ["PRINT", 1], ["EXIT", 0]], True,
         ["REGISTRO"], [], [],
         ["REGISTRO insertado", "ARENA insertada"]),
        ("arena_explicita_no_duplica",
         [["ARENA"], ["CONST", 6, 64],
          ["ALLOC", 0, 6], ["EXIT", 0]], True,
         ["ARENA"], [], [],
         ["ARENA insertado", "ARENA insertada",
          "REGISTRO insertado"]),
        ("red_sin_print_sin_registro",
         [["LLAVE_RED"], ["RED", 1, 0],
          ["EXIT", 0]], True, ["LLAVE_RED"], [],
         [], ["REGISTRO insertado",
              "ARENA insertada"]),
        ("prohibiciones_no_son_capacidades",
         [["SIN_DISCO"], ["SIN_RED_ENVIAR"],
          ["SIN_AZAR"], ["EXIT", 0]], True, [],
         ["SIN_AZAR", "SIN_DISCO",
          "SIN_RED_ENVIAR"], [],
         ["REGISTRO insertado", "ARENA insertada"]),
        ("humano_sin_extra",
         [["HUMANO_APRUEBA"], ["EXIT", 0]],
         True, ["HUMANO_APRUEBA"], [], [],
         ["REGISTRO insertado", "ARENA insertada"]),
        ("red_sin_llave_no_se_concede",
         [["RED", 1, 0], ["EXIT", 0]], False,
         [], [], [], ["REGISTRO insertado"]),
        ("archivo_sin_llave_no_se_concede",
         [["ARCHIVO", 1, 0], ["EXIT", 0]],
         False, [], [], [], []),
        ("tiempo_sin_llave_no_se_concede",
         [["TIEMPO", 1, 0], ["EXIT", 0]],
         False, [], [], [], []),
        ("azar_sin_llave_no_se_concede",
         [["AZAR", 1, 896], ["EXIT", 0]],
         False, [], [], [], []),
        ("hilo_sin_llave_no_se_concede",
         [["HILO", 0, 16], ["LABEL", 1],
          ["EXIT", 0]], False, [], [], [], []),
        ("externa_sin_llave_no_se_concede",
         [["EXTERNA", 1, 0], ["EXIT", 0]],
         False, [], [], [], []),
        ("fallo_reporta_lo_declarado",
         [["SIN_AZAR"], ["LLAVE_AZAR"],
          ["AZAR", 1, 896], ["EXIT", 0]],
         False, ["LLAVE_AZAR"], ["SIN_AZAR"],
         [], []),
        # v193: externa6/red6 sin llave no se
        # conceden; archivo escribir solo trae
        # su llave; tiempo+print no trae ARENA.
        ("externa6_sin_llaves_no_se_concede",
         [["EXTERNA6", 1, 0], ["EXIT", 0]],
         False, [], [], [],
         ["REGISTRO insertado", "ARENA insertada"]),
        ("red6_sin_llave_no_se_concede",
         [["RED6", 1, 0], ["EXIT", 0]], False,
         [], [], [], ["REGISTRO insertado"]),
        ("archivo_escribir_solo_su_llave",
         [["LLAVE_ARCHIVO_ESCRIBIR"],
          ["ARCHIVO", 1, 1], ["EXIT", 0]],
         True, ["LLAVE_ARCHIVO_ESCRIBIR"], [],
         [], ["REGISTRO insertado",
              "ARENA insertada"]),
        ("tiempo_y_print_sin_arena",
         [["LLAVE_TIEMPO"], ["TIEMPO", 1, 0],
          ["PRINT", 1], ["EXIT", 0]], True,
         ["LLAVE_TIEMPO", "REGISTRO"], [],
         ["REGISTRO insertado"],
         ["ARENA insertada"]),
        # v194: tiempo monotono y azar con
        # print solo su llave; humano+print.
        ("tiempo_monotono_solo_su_llave",
         [["LLAVE_TIEMPO"], ["TIEMPO", 1, 0],
          ["PRINT", 1], ["EXIT", 0]], True,
         ["LLAVE_TIEMPO", "REGISTRO"], [],
         ["REGISTRO insertado"],
         ["ARENA insertada"]),
        ("azar_con_print_solo_su_llave",
         [["LLAVE_AZAR"], ["AZAR", 1, 896],
          ["PRINT", 1], ["EXIT", 0]], True,
         ["LLAVE_AZAR", "REGISTRO"], [],
         ["REGISTRO insertado"],
         ["ARENA insertada"]),
        ("humano_con_print",
         [["HUMANO_APRUEBA"], ["CONST", 1, 1],
          ["PRINT", 1], ["EXIT", 0]], True,
         ["HUMANO_APRUEBA", "REGISTRO"], [],
         ["REGISTRO insertado"],
         ["ARENA insertada"]),
        ("sin_azar_solo_prohibicion",
         [["SIN_AZAR"], ["EXIT", 0]], True,
         [], ["SIN_AZAR"], [],
         ["REGISTRO insertado", "ARENA insertada"]),
        # v196: cerrar/soltar fd solo trae la
        # llave de su familia; externa sin
        # llave no se concede ni pa' cerrar.
        ("red_cierra_solo_su_llave",
         [["LLAVE_RED"], ["RED", 1, 0],
          ["RED", 2, 21], ["EXIT", 0]], True,
         ["LLAVE_RED"], [],
         [], ["REGISTRO insertado",
              "ARENA insertada"]),
        ("red6_suelta_solo_su_llave",
         [["LLAVE_RED6"], ["RED6", 1, 0],
          ["RED6", 2, 25], ["EXIT", 0]], True,
         ["LLAVE_RED6"], [],
         [], ["REGISTRO insertado",
              "ARENA insertada"]),
        ("archivo_cierra_solo_leer",
         [["LLAVE_ARCHIVO_LEER"],
          ["ARCHIVO", 1, 0], ["ARCHIVO", 2, 20],
          ["EXIT", 0]], True,
         ["LLAVE_ARCHIVO_LEER"], [],
         [], ["REGISTRO insertado",
              "ARENA insertada"]),
        ("externa_cierra_no_se_concede",
         [["EXTERNA", 1, 19], ["EXIT", 0]],
         False, [], [], [],
         ["REGISTRO insertado", "ARENA insertada"]),
        # v198: memoria cruda no concede llave
        # de efecto; ALLOC solo trae ARENA (y
        # REGISTRO si hay PRINT), LOADX/STOREX
        # solos no traen capacidad alguna.
        ("alloc_print_arena_registro_v198",
         [["CONST", 6, 64], ["ALLOC", 0, 6],
          ["PRINT", 0], ["EXIT", 0]], True,
         ["ARENA", "REGISTRO"], [],
         ["REGISTRO insertado", "ARENA insertada"],
         []),
        ("load64x_sin_capacidad_v198",
         [["LOAD64X", 2, 200], ["EXIT", 0]], True,
         [], [], [],
         ["REGISTRO insertado", "ARENA insertada"]),
        ("store8x_sin_capacidad_v198",
         [["STORE8X", 5, 8], ["EXIT", 0]], True,
         [], [], [],
         ["REGISTRO insertado", "ARENA insertada"]),
        ("push_pop_print_solo_registro_v198",
         [["CONST", 1, 7], ["PUSH", 1],
          ["POP", 2], ["PRINT", 2],
          ["EXIT", 0]], True,
         ["REGISTRO"], [],
         ["REGISTRO insertado"],
         ["ARENA insertada"]),
    ]
    filas = []
    for (caso, ops, valido, caps, prohib,
         ajustes_si, ajustes_no) in casos:
        r = via.autor(ops)
        filas.append({
            "caso": caso,
            "valido": r["valido"],
            "valido_esperado": valido,
            "capacidades": r.get("capacidades"),
            "capacidades_esperadas": caps,
            "prohibiciones":
                r.get("prohibiciones"),
            "prohibiciones_esperadas": prohib,
            "ajustes": r["ajustes"],
            "ok": (
                r["valido"] == valido
                and r.get("capacidades") == caps
                and r.get("prohibiciones")
                == prohib
                and all(a in r["ajustes"]
                        for a in ajustes_si)
                and all(a not in r["ajustes"]
                        for a in ajustes_no)),
        })
    return {
        "casos": filas,
        "total": len(filas),
        "ok_casos": sum(f["ok"] for f in filas),
        "ok": all(f["ok"] for f in filas),
        "nota": "autor inserta solo REGISTRO/"
                "ARENA exigidos y nunca concede "
                "llaves de efecto; el fallo "
                "reporta lo declarado",
    }


def mide():
    filas = []
    for (nombre, clase, id_v187, ops, python,
         equivalencia) in TAREAS:
        autor = via.autor(ops)
        compacto = json.dumps(
            ops, separators=(",", ":")).encode()
        verboso = json.dumps(
            [{"op": o[0],
              "a": o[1] if len(o) > 1 else 0,
              "b": o[2] if len(o) > 2 else 0}
             for o in ops],
            separators=(",", ":")).encode()
        bytes_python = len(python.encode("utf-8"))
        try:
            compile(python, nombre, "exec")
            python_compila = True
        except SyntaxError:
            python_compila = False
        salida_coincide = None
        if clase == "computo" and python_compila:
            salida_coincide = corre_python(python) \
                == simula(ops)
        bytes_signos = autor["bytes_signos"] or 0
        filas.append({
            "tarea": nombre,
            "clase": clase,
            "id_v187": id_v187,
            "ops": len(ops),
            "nodos": autor["nodos"],
            "primer_intento_valido":
                autor["valido"],
            "signos_valido": bool(
                autor["signos"]) and via.diagnostica(
                    autor["signos"])["valido"],
            "capacidades":
                autor.get("capacidades", []),
            "prohibiciones":
                autor.get("prohibiciones", []),
            "ajustes": autor["ajustes"],
            "bytes_compacto": len(compacto),
            "bytes_verboso": len(verboso),
            "bytes_python": bytes_python,
            "bytes_signos": bytes_signos,
            "tokens_proxy_compacto":
                tokens_proxy(len(compacto)),
            "tokens_proxy_verboso":
                tokens_proxy(len(verboso)),
            "tokens_proxy_python":
                tokens_proxy(bytes_python),
            "tokens_proxy_signos":
                tokens_proxy(bytes_signos),
            "razon_compacto_verboso": round(
                len(compacto) / len(verboso), 4),
            "razon_compacto_python": round(
                len(compacto) / bytes_python, 4),
            "equivalencia_python": equivalencia,
            "python_compila": python_compila,
            "python_ejecutado": clase == "computo",
            "salida_coincide": salida_coincide,
        })

    errores = []
    for (caso, rotas, reparadas, causa,
         nodo_esperado) in CASOS_AUTOR:
        roto = via.autor(rotas)
        errores.append(_fila_error(
            caso, "autor", roto["diagnosticos"],
            causa, nodo_esperado,
            via.autor(reparadas)["valido"]))
    # Errores de texto signos via diagnostica();
    # la reparacion es re-autorar las ops (huella
    # y canonico automaticos), no editar glifos.
    ops_print = [["CONST", 1, 42], ["PRINT", 1],
                 ["CONST", 0, 0], ["EXIT", 0]]
    signos_ok = via.autor(ops_print)["signos"]
    cabeza, _, huella = signos_ok.rpartition("⍟")
    casos_signos = [
        ("signo_desconocido",
         signos_ok.replace("◆", "?", 1),
         "signo desconocido", 2),
        ("cero_a_la_izquierda",
         signos_ok.replace("◆1:42", "◆01:42"),
         "cero a la izquierda", 2),
        ("huella_no_calza",
         cabeza + "⍟" + str(int(huella) + 1),
         "huella no calza", 6),
        # v191: canonico y estructura de signos.
        ("b_cero_explicito",
         signos_ok.replace("◆1:42", "◆1:0"),
         "b=0 explicito no canonico", 2),
        ("cero_explicito",
         signos_ok.replace("⎙1", "⎙0"),
         "cero explicito no canonico", 3),
        ("operandos_mal",
         signos_ok.replace("◆1:42", "◆1:x"),
         "operandos mal", 2),
        ("nodo_vacio",
         signos_ok.replace("·", "··", 1),
         "vacio", 1),
        ("sin_forma",
         signos_ok.split("·", 1)[1],
         "el primer nodo no es FORMA", 0),
        ("falta_huella_final",
         signos_ok.rsplit("·", 1)[0],
         "falta huella final", 5),
        ("texto_no_canonico",
         signos_ok.replace("·", " ", 1),
         "texto no canonico", None),
        # v193: numero que pasa u64 y HUELLA
        # con b en texto signos.
        ("numero_pasa_u64",
         signos_ok.replace(
             "◆1:42", "◆1:18446744073709551616"),
         "numero pasa de u64", 2),
        ("huella_con_b_signos",
         signos_ok + ":1",
         "HUELLA con b no cero", 6),
    ]
    for caso, texto, causa, nodo_esperado \
            in casos_signos:
        diag = via.diagnostica(texto)
        errores.append(_fila_error(
            caso, "signos", diag["diagnosticos"],
            causa, nodo_esperado,
            via.autor(ops_print)["valido"]))

    subconjunto = _totales(
        [f for f in filas if f["id_v187"]])
    subconjunto["coincide_v187"] = (
        subconjunto["bytes_compacto"] == 1223
        and subconjunto["bytes_verboso"] == 2517
        and subconjunto["razon_compacto_verboso"]
        == 0.4859)
    nuevos191 = {
        "writefile_sin_llave", "hilo_sin_llave",
        "azar_sin_llave", "readfile_sin_llave",
        "archivo_sin_llave", "ret_con_a",
        "etiqueta_enorme",
        "jnz_etiqueta_no_definida",
        "hilo_etiqueta_no_definida",
        "paquete_indexado_imposible",
        "vec_paquete_imposible",
        "ancho_zmm_sin_detecta",
        "red_paquete_imposible",
        "tiempo_paquete_imposible",
        "externa6_duplicada",
        "externa6_imposible",
        "dict_clave_desconocida",
        "dict_sin_ops", "dict_forma_no_entera",
        "dict_forma_no_calza",
        "entrada_cuatro_campos",
        "operando_bool", "operando_fuera_u64",
        "forma_con_b", "b_cero_explicito",
        "cero_explicito", "operandos_mal",
        "nodo_vacio", "sin_forma",
        "falta_huella_final",
        "texto_no_canonico"}
    nuevos192 = {
        "archivo_sub_desconocida",
        "archivo_agregar_sin_llave",
        "sin_disco_con_archivo",
        "etiqueta_cero_salto",
        "const_registro_igual_destino",
        "dict_ops_no_lista", "entrada_texto",
        "nombre_minuscula"}
    nuevos194 = {
        "sin_azar_con_llave_azar",
        "jz_etiqueta_no_definida",
        "nombre_con_tab", "archivo_sub_ajena"}
    nuevos196 = {
        "red_cierra_sin_llave",
        "externa_cierra_sin_llave",
        "externa6_cierra_sin_llaves",
        "archivo_cierra_sin_llave",
        "red6_espera_imposible"}
    nuevos198 = {
        "alloc_registro_fuera_v198",
        "load64x_registro_fuera_v198",
        "store8x_registro_fuera_v198",
        "push_registro_fuera_v198",
        "store64x_paquete_imposible_v198"}
    nuevos193 = {
        "nombre_con_espacios", "nombre_no_texto",
        "externa6b_duplicada",
        "sin_red_enviar_con_externa",
        "sin_disco_con_externa6",
        "red6_paquete_imposible",
        "externa_paquete_imposible",
        "archivo_pread_con_llave_escribir",
        "jz_registro_fuera", "operando_negativo",
        "numero_pasa_u64", "huella_con_b_signos"}
    subconjunto191 = _totales(filas[:37])
    errores191 = [e for e in errores
                  if e["caso"] not in nuevos192
                  and e["caso"] not in nuevos193
                  and e["caso"] not in nuevos194
                  and e["caso"] not in nuevos196
                  and e["caso"] not in nuevos198
                  and e["caso"] not in nuevos198]
    subconjunto191["errores"] = {
        "casos": len(errores191),
        "detectados": sum(e["detectado"]
                          for e in errores191),
        "reparados_tras_diagnostico": sum(
            e["reparacion_valida"]
            for e in errores191)}
    subconjunto191["coincide_v191"] = (
        subconjunto191["tareas"] == 37
        and subconjunto191["bytes_compacto"]
        == 4027
        and subconjunto191["bytes_verboso"]
        == 8069
        and subconjunto191["razon_compacto_verboso"]
        == 0.4991
        and subconjunto191["razon_compacto_python"]
        == 2.2829
        and subconjunto191["errores"]["casos"]
        == 63)
    subconjunto190 = _totales(filas[:28])
    errores190 = [e for e in errores
                  if e["caso"] not in nuevos191
                  and e["caso"] not in nuevos192
                  and e["caso"] not in nuevos193
                  and e["caso"] not in nuevos194
                  and e["caso"] not in nuevos196
                  and e["caso"] not in nuevos198
                  and e["caso"] not in nuevos198]
    subconjunto190["errores"] = {
        "casos": len(errores190),
        "detectados": sum(e["detectado"]
                          for e in errores190),
        "reparados_tras_diagnostico": sum(
            e["reparacion_valida"]
            for e in errores190)}
    subconjunto190["coincide_v190"] = (
        subconjunto190["tareas"] == 28
        and subconjunto190["bytes_compacto"]
        == 3264
        and subconjunto190["bytes_verboso"]
        == 6515
        and subconjunto190["razon_compacto_verboso"]
        == 0.501
        and subconjunto190["razon_compacto_python"]
        == 2.2793
        and subconjunto190["errores"]["casos"]
        == 32)
    # Subconjunto v192 exacto: primeras 42
    # tareas y 71 errores sin los nuevos v193.
    subconjunto192 = _totales(filas[:42])
    errores192 = [e for e in errores
                  if e["caso"] not in nuevos193
                  and e["caso"] not in nuevos194
                  and e["caso"] not in nuevos196
                  and e["caso"] not in nuevos198
                  and e["caso"] not in nuevos198]
    subconjunto192["errores"] = {
        "casos": len(errores192),
        "detectados": sum(e["detectado"]
                          for e in errores192),
        "reparados_tras_diagnostico": sum(
            e["reparacion_valida"]
            for e in errores192)}
    subconjunto192["coincide_v192"] = (
        subconjunto192["tareas"] == 42
        and subconjunto192["bytes_compacto"]
        == 4551
        and subconjunto192["bytes_verboso"]
        == 9108
        and subconjunto192["razon_compacto_verboso"]
        == 0.4997
        and subconjunto192["razon_compacto_python"]
        == 2.2519
        and subconjunto192["errores"]["casos"]
        == 71)
    subconjunto193 = _totales(filas[:50])
    errores193 = [e for e in errores
                  if e["caso"] not in nuevos194
                  and e["caso"] not in nuevos196
                  and e["caso"] not in nuevos198
                  and e["caso"] not in nuevos198]
    subconjunto193["errores"] = {
        "casos": len(errores193),
        "detectados": sum(e["detectado"]
                          for e in errores193),
        "reparados_tras_diagnostico": sum(
            e["reparacion_valida"]
            for e in errores193)}
    subconjunto193["coincide_v193"] = (
        subconjunto193["tareas"] == 50
        and subconjunto193["bytes_compacto"]
        == 5348
        and subconjunto193["bytes_verboso"]
        == 10712
        and subconjunto193["razon_compacto_verboso"]
        == 0.4993
        and subconjunto193["razon_compacto_python"]
        == 2.268
        and subconjunto193["errores"]["casos"]
        == 83)
    # Subconjunto v195 exacto: primeras 58
    # tareas y 87 errores sin los nuevos v196
    # (v194 y v195 compartieron corpus).
    subconjunto195 = _totales(filas[:58])
    errores195 = [e for e in errores
                  if e["caso"] not in nuevos196
                  and e["caso"] not in nuevos198
                  and e["caso"] not in nuevos198]
    subconjunto195["errores"] = {
        "casos": len(errores195),
        "detectados": sum(e["detectado"]
                          for e in errores195),
        "reparados_tras_diagnostico": sum(
            e["reparacion_valida"]
            for e in errores195)}
    subconjunto195["coincide_v195"] = (
        subconjunto195["tareas"] == 58
        and subconjunto195["bytes_compacto"]
        == 6193
        and subconjunto195["bytes_verboso"]
        == 12453
        and subconjunto195["bytes_python"]
        == 2559
        and subconjunto195["razon_compacto_verboso"]
        == 0.4973
        and subconjunto195["razon_compacto_python"]
        == 2.4201
        and subconjunto195["errores"]["casos"]
        == 87)
    # Subconjunto v196 exacto: primeras 64
    # tareas y 92 errores sin los nuevos v198
    # (v197 no toco autoria).
    subconjunto196 = _totales(filas[:64])
    errores196 = [e for e in errores
                  if e["caso"] not in nuevos198]
    subconjunto196["errores"] = {
        "casos": len(errores196),
        "detectados": sum(e["detectado"]
                          for e in errores196),
        "reparados_tras_diagnostico": sum(
            e["reparacion_valida"]
            for e in errores196)}
    subconjunto196["coincide_v196"] = (
        subconjunto196["tareas"] == 64
        and subconjunto196["bytes_compacto"]
        == 6835
        and subconjunto196["bytes_verboso"]
        == 13715
        and subconjunto196["bytes_python"]
        == 3016
        and subconjunto196["razon_compacto_verboso"]
        == 0.4984
        and subconjunto196["razon_compacto_python"]
        == 2.2662
        and subconjunto196["errores"]["casos"]
        == 92)
    capacidades_minimas = _capacidades_minimas()
    primer = sum(f["primer_intento_valido"]
                 for f in filas)
    resumen_errores = {
        "casos": len(errores),
        "detectados": sum(e["detectado"]
                          for e in errores),
        "causa_encontrada": sum(
            e["causa_encontrada"] for e in errores),
        "sugerencia_especifica": sum(
            e["sugerencia_especifica"]
            for e in errores),
        "nodo_correcto": sum(e["nodo_correcto"]
                             for e in errores),
        "reparados_tras_diagnostico": sum(
            e["reparacion_valida"] for e in errores),
        "bytes_diagnostico_total": sum(
            e["bytes_diagnostico"] for e in errores),
        "tokens_proxy_diagnostico_total": sum(
            e["tokens_proxy_diagnostico"]
            for e in errores),
    }
    # Subconjunto v188: primeras 18 tareas y
    # 23 errores sin los 6 nuevos de v189;
    # la insignia v188 sigue midiendo su
    # corpus historico exacto.
    nuevos189 = {"red6_sin_llave",
                 "externa_sin_llave",
                 "externa_destino_imposible",
                 "externa_duplicada",
                 "externa6_incompleta",
                 "sin_red_enviar_con_red6"}
    subconjunto188 = _totales(filas[:18])
    errores188 = [e for e in errores
                  if e["caso"] not in nuevos189
                  and e["caso"] not in nuevos191
                  and e["caso"] not in nuevos192
                  and e["caso"] not in nuevos193
                  and e["caso"] not in nuevos194
                  and e["caso"] not in nuevos196
                  and e["caso"] not in nuevos198
                  and not e["caso"].startswith(
                      "ajeno_")]
    subconjunto188["errores"] = {
        "casos": len(errores188),
        "detectados": sum(e["detectado"]
                          for e in errores188),
        "reparados_tras_diagnostico": sum(
            e["reparacion_valida"]
            for e in errores188)}
    subconjunto188["coincide_v188"] = (
        subconjunto188["tareas"] == 18
        and subconjunto188["bytes_compacto"]
        == 2169
        and subconjunto188["bytes_verboso"]
        == 4409
        and subconjunto188["razon_compacto_verboso"]
        == 0.4919
        and subconjunto188["errores"]["casos"]
        == 23)
    # Subconjunto v189: primeras 23 tareas y
    # 29 errores sin los 3 ajenos de v190.
    nuevos190 = {"ajeno_red_leer_forma3",
                 "ajeno_presupuesto_forma3",
                 "ajeno_n_forma3"}
    subconjunto189 = _totales(filas[:23])
    errores189 = [e for e in errores
                  if e["caso"] not in nuevos190
                  and e["caso"] not in nuevos191
                  and e["caso"] not in nuevos192
                  and e["caso"] not in nuevos193
                  and e["caso"] not in nuevos194
                  and e["caso"] not in nuevos196
                  and e["caso"] not in nuevos198
                  and e["caso"] not in nuevos198]
    subconjunto189["errores"] = {
        "casos": len(errores189),
        "detectados": sum(e["detectado"]
                          for e in errores189),
        "reparados_tras_diagnostico": sum(
            e["reparacion_valida"]
            for e in errores189)}
    subconjunto189["coincide_v189"] = (
        subconjunto189["tareas"] == 23
        and subconjunto189["bytes_compacto"]
        == 2660
        and subconjunto189["bytes_verboso"]
        == 5322
        and subconjunto189["razon_compacto_verboso"]
        == 0.4998
        and subconjunto189["razon_compacto_python"]
        == 2.2971
        and subconjunto189["errores"]["casos"]
        == 29)
    # Subconjunto v190: primeras 28 tareas y
    # 32 errores sin los nuevos de v191.
    ok = (
        primer == len(filas)
        and all(f["signos_valido"] for f in filas)
        and all(f["python_compila"] for f in filas)
        and all(f["salida_coincide"]
                for f in filas
                if f["clase"] == "computo")
        and subconjunto["coincide_v187"]
        and subconjunto188["coincide_v188"]
        and subconjunto189["coincide_v189"]
        and subconjunto190["coincide_v190"]
        and subconjunto191["coincide_v191"]
        and subconjunto192["coincide_v192"]
        and subconjunto193["coincide_v193"]
        and subconjunto195["coincide_v195"]
        and capacidades_minimas["ok"]
        and resumen_errores["detectados"]
        == len(errores)
        and resumen_errores["causa_encontrada"]
        == len(errores)
        and resumen_errores["sugerencia_especifica"]
        == len(errores)
        and resumen_errores["nodo_correcto"]
        == len(errores)
        and resumen_errores[
            "reparados_tras_diagnostico"]
        == len(errores))
    totales = _totales(filas)
    return {
        "ok": ok,
        "version": 198,
        "modelo_externo": "UNVERIFIED",
        "x07": "UNVERIFIED",
        "nota": "proxy local de superficie y de "
                "diagnostico/reparacion guionizada, "
                "no corrida LLM, no pass@1/pass@3 "
                "y las tareas de computo no "
                "resuelven el catalogo t01..t06",
        "convenciones": {
            "compacto": "JSON sin espacios de ops, "
                        "sin LF final",
            "verboso": "JSON sin espacios, un "
                       "objeto {op,a,b} por nodo, "
                       "sin LF final (v187)",
            "python": "fuente escrita a mano con "
                      "LF final; computo ejecutado "
                      "y contrastado, efectos solo "
                      "compile()",
            "signos": "archivo de autor() con LF "
                      "final, glifos UTF-8",
            "tokens_proxy": "ceil(bytes/4), "
                            "estimador declarado "
                            "del PROTOCOLO; no es "
                            "tokenizador de modelo",
        },
        "tareas": filas,
        "totales": totales,
        "totales_por_clase": {
            clase: _totales([f for f in filas
                             if f["clase"] == clase])
            for clase in ("computo", "efecto")},
        "subconjunto_v187": subconjunto,
        "subconjunto_v188": subconjunto188,
        "subconjunto_v189": subconjunto189,
        "subconjunto_v190": subconjunto190,
        "subconjunto_v191": subconjunto191,
        "subconjunto_v192": subconjunto192,
        "subconjunto_v193": subconjunto193,
        "subconjunto_v195": subconjunto195,
        "subconjunto_v196": subconjunto196,
        "capacidades_minimas":
            capacidades_minimas,
        # Compatibilidad de lectura v187: estos
        # tres campos ahora son el total v198, no
        # el subconjunto; el subconjunto exacto
        # vive en subconjunto_v187.
        "bytes_compacto": totales["bytes_compacto"],
        "bytes_verboso": totales["bytes_verboso"],
        "razon_compacto_verboso":
            totales["razon_compacto_verboso"],
        "primer_intento_autor": {
            "validas": primer,
            "total": len(filas),
            "razon": round(primer / len(filas), 4),
            "nota": "corpus curado a mano; mide "
                    "aceptacion de autor(), no "
                    "acierto de un modelo",
        },
        "errores": errores,
        "resumen_errores": resumen_errores,
        "limites": [
            "sin LLM externo: X07 UNVERIFIED",
            "Python de efectos aproximado y no "
            "ejecutado; llaves/prohibiciones void "
            "no tienen equivalente declarativo "
            "en Python",
            "EXTERNA/EXTERNA6/RED6 cubiertas en "
            "superficie desde v189; destino "
            "clavado en la llave, sin corrida "
            "de red en esta medicion",
            "reparacion guionizada siguiendo la "
            "sugerencia; un modelo podria no "
            "seguirla",
            "capacidades minimas medidas sobre "
            "autor() local; no prueban que un "
            "modelo declare solo lo minimo",
            "fd por familia y limite TTL v196 "
            "solo en superficie de autor()/"
            "computo; la procedencia fd por "
            "rangos y el rebinding DNS de "
            "corrida no se miden aqui",
            "memoria cruda FORMA3 v198 solo en "
            "superficie de autor(); sin tipos ni "
            "bounds internos, la contencion de "
            "corrida se mide en conformidad y "
            "Python bytearray/struct si tiene "
            "bounds: equivalencia aproximada",
            "tokens proxy ceil(bytes/4) castiga "
            "glifos UTF-8; no ordena lenguajes",
        ],
    }


if __name__ == "__main__":
    print(json.dumps(mide(), ensure_ascii=False,
                     indent=2))
