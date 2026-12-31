#!/usr/bin/env python3
# void v199: sockaddr destino acotado por
# escalares BPF igual que politica/seccomp.py
# (socket STREAM/familia/protocolo, bind/
# connect addrlen exacto por token, sendto
# destino NULL, setsockopt/getsockopt/
# accept/listen/shutdown/fcntl/poll/
# process_vm acotados). Puntero sockaddr
# no se lee (TOCTOU): IP/puerto residual.
# Tokens longitudes_bind=/connect=; sin
# token con bind/connect permitidos =
# EPERM fail-closed. Base v193: familia
# sockaddr clavada en
# socket() via BPF (domain args[0], offset
# 16): token opcional familias=2,10 antes
# de --; argv viejo sin token sigue
# parseando, pero si socket esta en la
# allowlist y familias falta o va vacia,
# fail-closed: socket siempre EPERM.
# Base v140: ayudante dentro del sandbox.
# Corre como ultimo paso antes del programa IA:
# baja uid/gid si el servicio es root, pone
# no_new_privs, instala seccomp allowlist por
# capacidades otorgadas y exec del ELF void.
# El ELF nunca sale del servicio; este ayudante
# no lee politica ni claves. Solo biblioteca
# estandar. Sin emojis.
import ctypes, os, platform, struct, sys

# Numeros x86_64. La lista llega por argv desde
# el servicio segun capacidades pedidas y
# otorgadas; aqui solo se instala el filtro.
AUDIT_ARCH = {"x86_64": 0xC000003E,
              "aarch64": 0xC00000B7}
def arch_host():
    m = platform.machine().lower()
    if m in ("aarch64", "arm64"):
        return "aarch64"
    if m in ("x86_64", "amd64"):
        return "x86_64"
    raise ValueError(
        f"arch host desconocida: {m}")
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000
BPF_LD_W_ABS = 0x20
BPF_JMP_JEQ_K = 0x15
BPF_RET_K = 0x06
PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
EPERM = 1


class SockFilter(ctypes.Structure):
    _fields_ = [("code", ctypes.c_ushort),
                ("jt", ctypes.c_ubyte),
                ("jf", ctypes.c_ubyte),
                ("k", ctypes.c_uint)]


class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort),
                ("filter", ctypes.POINTER(SockFilter))]


NR_SOCKET = {"x86_64": 41, "aarch64": 198}
FAMILIAS_VALIDAS = {2, 10}  # AF_INET, AF_INET6


NR_RED={
 "x86_64":{"socket":41,"connect":42,"accept":43,
  "sendto":44,"shutdown":48,"bind":49,"listen":50,
  "setsockopt":54,"getsockopt":55,"fcntl":72,
  "poll":7,"process_vm_readv":310,
  "process_vm_writev":311},
 "aarch64":{"socket":198,"bind":200,"listen":201,
  "accept":202,"connect":203,"sendto":206,
  "setsockopt":208,"getsockopt":209,"shutdown":210,
  "fcntl":25,"poll":73,"process_vm_readv":270,
  "process_vm_writev":271}}
def _bloque_chequeo(tipo,dato):
    # Devuelve lista de (code,jt,jf,k) con saltos
    # simbolicos: "allow", "errno", "sig" (siguiente
    # chequeo dentro del bloque) o etiqueta local.
    # ld arg i bajo: offset 16+i*8; alto +4.
    ins=[]
    def ld(i,alto=False):
        ins.append((0x20,0,0,16+i*8+(4 if alto else 0)))
    def jeq(k,jt="sig",jf="errno"):
        ins.append((0x15,jt,jf,k))
    def jne(k,jt="sig",jf="errno"):
        ins.append((0x15,jf,jt,k))
    if tipo=="flags":
        ld(0,True) if False else ins.append((0x20,0,0,dato))
        ins.append((0x54,0,0,(3|64|512|1024)))
        jeq(0,"allow","errno")
        return ins
    if tipo=="socket":
        familias=dato
        if not familias:
            return [(0x06,0,0,0x00050001)]
        ld(0)
        for j,fam in enumerate(familias):
            jeq(fam,"tipo",
                "sig" if j+1<len(familias) else "errno")
        ins.append(("tipo",))
        ld(1)
        ins.append((0x54,0,0,0xFFF7F7FE))
        jeq(0)
        ld(1)
        ins.append((0x54,0,0,0x000F))
        jeq(1)
        ld(2)
        jeq(0,"allow","proto6")
        ins.append(("proto6",))
        jeq(6,"allow","errno")
        return ins
    if tipo=="sockaddr":
        largos=dato
        if not largos:
            return [(0x06,0,0,0x00050001)]
        # puntero no nulo (bajo o alto)
        ld(1); jne(0,"largo","alto")
        ins.append(("alto",)); ld(1,True); jne(0,"largo","errno")
        ins.append(("largo",)); ld(2)
        for j,largo in enumerate(largos):
            jeq(largo,"allow",
                "sig" if j+1<len(largos) else "errno")
        return ins
    if tipo=="sendto":
        ld(3); ins.append((0x54,0,0,0xFFFFBFFF)); jeq(0)
        ld(4); jeq(0)
        ld(4,True); jeq(0)
        ld(5); jeq(0,"allow","errno")
        return ins
    if tipo=="setsockopt":
        combos=((1,2,4),(41,26,4),(1,20,16),(1,21,16))
        for j,(nivel,opt,largo) in enumerate(combos):
            sig=f"combo{j+1}"
            ld(1); jeq(nivel,"sig",sig)
            ld(2); jeq(opt,"sig",sig)
            ld(4); jeq(largo,"allow",sig)
            ins.append((sig,))
        ins.append((0x06,0,0,0x00050001))
        return ins
    if tipo=="getsockopt":
        ld(1); jeq(1)
        ld(2); jeq(4,"allow","errno")
        return ins
    if tipo=="accept":
        ld(1); jeq(0)
        ld(1,True); jeq(0)
        ld(2); jeq(0)
        ld(2,True); jeq(0,"allow","errno")
        return ins
    if tipo=="listen":
        ld(1)
        ins.append((0x25,"errno","allow",128))  # jgt
        return ins
    if tipo=="shutdown":
        ld(1)
        ins.append((0x25,"errno","allow",2))
        return ins
    if tipo=="fcntl":
        ld(1)
        for j,cmd in enumerate((3,4,1030)):
            jeq(cmd,"allow",
                "sig" if j<2 else "errno")
        return ins
    if tipo=="poll":
        ld(1)
        ins.append((0x25,"errno","sig",1024))
        if dato=="ppoll":
            ld(3); jeq(0)
            ld(3,True); jeq(0)
            ld(4); jeq(0,"allow","errno")
        else:
            ins.append((0x06,0,0,0x7FFF0000))
        return ins
    if tipo=="process_vm":
        ld(2); jeq(1)
        ld(4); jeq(1)
        ld(5); jeq(0,"allow","errno")
        return ins
    raise ValueError(f"chequeo seccomp desconocido: {tipo}")
def _resuelve_bloque(ins,base,allow_i,errno_i):
    etiquetas={}
    pos=base
    for x in ins:
        if len(x)==1:
            etiquetas[x[0]]=pos
        else:
            pos+=1
    salida=[]
    pos=base
    for x in ins:
        if len(x)==1:
            continue
        code,jt,jf,k=x
        def salto(v):
            if isinstance(v,int):
                return v
            if v=="allow":
                destino=allow_i
            elif v=="errno":
                destino=errno_i
            elif v=="sig":
                destino=pos+1
            else:
                destino=etiquetas[v]
            d=destino-pos-1
            assert 0<=d<=255,(v,d,pos)
            return d
        salida.append((code,salto(jt),salto(jf),k))
        pos+=1
    return salida

def instala_seccomp(permitidas, solo_lectura=False,
                    familias=None,
                    longitudes_bind=None,
                    longitudes_connect=None):
    # Mismo BPF que politica/seccomp.py v199.
    permitidas=sorted(set(permitidas))
    arch = arch_host()
    familias=sorted(set(familias or ()))
    if not set(familias) <= FAMILIAS_VALIDAS:
        raise ValueError(f"familias seccomp invalidas: {familias}")
    for nombre,largos in (("bind",longitudes_bind),
                          ("connect",longitudes_connect)):
        if largos is not None and not set(largos) <= {16,28}:
            raise ValueError(
                f"longitudes {nombre} invalidas: {largos}")
    chequeos={}
    if solo_lectura:
        if arch == "aarch64":
            if 56 in permitidas: chequeos[56]=("flags",32)
        else:
            if 2 in permitidas: chequeos[2]=("flags",24)
            if 257 in permitidas: chequeos[257]=("flags",32)
    nr=NR_RED[arch]
    if nr["socket"] in permitidas:
        chequeos[nr["socket"]]=("socket",familias)
    if nr["bind"] in permitidas:
        chequeos[nr["bind"]]=("sockaddr",
            sorted(set(longitudes_bind or ())))
    if nr["connect"] in permitidas:
        chequeos[nr["connect"]]=("sockaddr",
            sorted(set(longitudes_connect or ())))
    for nombre in ("sendto","setsockopt","getsockopt",
                   "accept","listen","shutdown","fcntl"):
        if nr[nombre] in permitidas:
            chequeos[nr[nombre]]=(nombre,None)
    if nr["poll"] in permitidas:
        chequeos[nr["poll"]]=("poll",
            "ppoll" if arch=="aarch64" else "poll")
    for nombre in ("process_vm_readv","process_vm_writev"):
        if nr[nombre] in permitidas:
            chequeos[nr[nombre]]=("process_vm",None)
    bloques={n_: _bloque_chequeo(tipo,dato)
             for n_,(tipo,dato) in chequeos.items()}
    def tamano(n_):
        return sum(1 for x in bloques[n_] if len(x)>1)
    n=len(permitidas); base=4; orden=sorted(chequeos)
    inicios={}; pos=base+n+1
    for n_ in orden:
        inicios[n_]=pos; pos+=tamano(n_)
    errno_i=pos; allow_i=errno_i+1
    ins=[SockFilter(BPF_LD_W_ABS,0,0,4),
         SockFilter(BPF_JMP_JEQ_K,1,0,AUDIT_ARCH[arch]),
         SockFilter(BPF_RET_K,0,0,SECCOMP_RET_KILL_PROCESS),
         SockFilter(BPF_LD_W_ABS,0,0,0)]
    if n>200: raise ValueError("allowlist seccomp enorme")
    for i,n_ in enumerate(permitidas):
        destino=inicios[n_] if n_ in chequeos else allow_i
        ins.append(SockFilter(BPF_JMP_JEQ_K,destino-(base+i)-1,0,n_))
    ins.append(SockFilter(0x05,0,0,errno_i-(base+n)-1))
    for n_ in orden:
        bloque=_resuelve_bloque(bloques[n_],len(ins),allow_i,errno_i)
        assert len(ins)==inicios[n_]
        ins.extend(SockFilter(*x) for x in bloque)
    ins.append(SockFilter(BPF_RET_K,0,0,SECCOMP_RET_ERRNO|EPERM))
    ins.append(SockFilter(BPF_RET_K,0,0,SECCOMP_RET_ALLOW))
    if not all(0<=x.jt<=255 and 0<=x.jf<=255 for x in ins):
        raise ValueError("salto BPF seccomp fuera de rango")
    arreglo=(SockFilter*len(ins))(*ins)
    prog=SockFprog(len(ins),arreglo)
    libc=ctypes.CDLL(None,use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0):
        raise OSError(ctypes.get_errno(),"prctl no_new_privs")
    if libc.prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,ctypes.byref(prog),0,0):
        raise OSError(ctypes.get_errno(),"prctl seccomp")

def instala_landlock(modo):
    # v184: openat2 flags viven tras puntero y
    # BPF no los ve; Landlock deniega escritura
    # en todo el arbol salvo lectura/ejecucion
    # de /work, /dev y /usr. Sin Landlock: fail-closed.
    # v188: Landlock siempre, no solo en
    # solo-lectura, y sin /usr. Medido en
    # servicio: READFILE /usr/bin/python3 leia
    # el host (la regla /usr era pa' el
    # ayudante, pero el programa la heredaba)
    # y declarar disco.escribir quitaba el
    # Landlock entero. El ayudante ya cargo
    # Python antes de restringir y el ELF es
    # estatico en /work: solo /work (rw en
    # escritura, ro en solo-lectura) y /dev.
    libc=ctypes.CDLL(None,use_errno=True)
    abi=libc.syscall(444,None,0,1)
    if abi<1:
        raise OSError(ctypes.get_errno(),"landlock no disponible")
    # handled: execute..ioctl_dev (ABI>=2 recorta)
    handled=(1<<15)-1 if abi>=2 else (1<<13)-1
    attr=struct.pack("<Q",handled)
    fd=libc.syscall(444,attr,len(attr),0)
    if fd<0: raise OSError(ctypes.get_errno(),"landlock_create_ruleset")
    try:
        if modo=="escritura":
            # /work: todo lo handled; /dev:
            # read_file|write_file|read_dir
            # (WRITEFILE /dev/null sigue valiendo,
            # crear nodos en /dev no).
            reglas=(("/work",handled),("/dev",4|2|8))
        else:
            # read_file|read_dir|execute
            reglas=(("/work",4|8|1),("/dev",4|8|1))
        for ruta,acceso in reglas:
            dfd=os.open(ruta,os.O_RDONLY|os.O_DIRECTORY)
            try:
                regla=struct.pack("<Qi",acceso,dfd)
                if libc.syscall(445,fd,1,regla,0):
                    raise OSError(ctypes.get_errno(),"landlock_add_rule "+ruta)
            finally: os.close(dfd)
        if libc.prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0):
            raise OSError(ctypes.get_errno(),"prctl no_new_privs")
        if libc.syscall(446,fd,0):
            raise OSError(ctypes.get_errno(),"landlock_restrict_self")
    finally: os.close(fd)


def main(argv):
    # Uso: aisla_ayudante.py UID GID NR,NR,...
    #      [solo-lectura|escritura]
    #      [familias=2,10] -- /work/programa [args]
    # familias= sin numeros = ninguna familia
    # (socket EPERM); sin token (argv viejo)
    # igual fail-closed si socket va permitido.
    # El servicio deriva el token de capacidades:
    # red/externa->2, red6/externa6->10.
    modo=None; corte=4; familias=None
    longitudes_bind=None; longitudes_connect=None
    while corte < len(argv) and argv[corte] != "--":
        token=argv[corte]
        if token in ("solo-lectura","escritura"):
            modo=token
        elif token.startswith("longitudes_bind=") \
                or token.startswith("longitudes_connect="):
            es_bind=token.startswith("longitudes_bind=")
            if (longitudes_bind if es_bind
                    else longitudes_connect) is not None:
                print(f"{token.split('=')[0]}= repetido",
                      file=sys.stderr)
                return 2
            try:
                largos=[int(x) for x in
                        token.split("=",1)[1].split(",")
                        if x]
            except ValueError:
                print(f"longitudes invalido: {token}",
                      file=sys.stderr)
                return 2
            if not set(largos) <= {16,28}:
                print(f"longitudes invalido: {token}",
                      file=sys.stderr)
                return 2
            if es_bind:
                longitudes_bind=largos
            else:
                longitudes_connect=largos
        elif token.startswith("familias="):
            if familias is not None:
                print("familias= repetido", file=sys.stderr)
                return 2
            try:
                familias=[int(x) for x in
                          token[len("familias="):].split(",")
                          if x]
            except ValueError:
                print(f"familias= invalido: {token}",
                      file=sys.stderr)
                return 2
            if not set(familias) <= FAMILIAS_VALIDAS:
                print(f"familias= invalido: {token}",
                      file=sys.stderr)
                return 2
        else:
            break
        corte+=1
    if modo is None:
        print("uso: aisla_ayudante.py UID GID "
              "SYSCALLS solo-lectura|escritura "
              "[familias=2,10] -- PROGRAMA [args] "
              "(modo obligatorio, fail-closed)",
              file=sys.stderr)
        return 2
    if len(argv) < corte+2 or argv[corte] != "--":
        print("uso: aisla_ayudante.py UID GID "
              "SYSCALLS [solo-lectura|escritura] "
              "[familias=2,10] -- PROGRAMA [args]",
              file=sys.stderr)
        return 2
    uid, gid = int(argv[1]), int(argv[2])
    permitidas = [int(x) for x in argv[3].split(",")
                  if x]
    programa, args = argv[corte+1], argv[corte+2:]
    os.environ.clear()
    if os.geteuid() == 0 and uid != 0:
        os.setgroups([])
        os.setgid(gid)
        os.setuid(uid)
    if os.geteuid() == 0 and uid != 0:
        print("no se pudo bajar uid", file=sys.stderr)
        return 9
    try:
        instala_landlock(modo)
        instala_seccomp(permitidas,modo=="solo-lectura",
                        familias,longitudes_bind,
                        longitudes_connect)
    except (OSError,ValueError) as exc:
        print(f"aisla: {exc}",file=sys.stderr); return 9
    os.execv(programa, [programa] + args)
    return 9


if __name__ == "__main__":
    sys.exit(main(sys.argv))
