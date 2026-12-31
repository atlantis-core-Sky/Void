# void v199 seccomp fino x86_64 + ARM64:
# sockaddr destino acotado por escalares:
# socket familia + SOCK_STREAM (solo flags
# NONBLOCK/CLOEXEC) + protocolo 0/TCP;
# bind/connect addrlen exacto 16/28 segun
# capacidad y puntero no nulo; sendto solo
# destino NULL/largo 0/MSG_NOSIGNAL (sin
# canal UDP); setsockopt solo REUSEADDR,
# IPV6_V6ONLY y timeouts externa; getsockopt
# solo SO_ERROR; accept sin sockaddr,
# listen<=128, shutdown<=2, fcntl solo
# GETFL/SETFL/F_DUPFD_CLOEXEC, poll/ppoll
# nfds<=1024 y process_vm_* con iovcnt=1/
# flags=0 pa' la copia poll sin segfault.
# Residual honesto: BPF no lee el puntero
# sockaddr sin TOCTOU, asi que IP/puerto
# dentro de un sockaddr de familia/largo
# correctos NO se inspeccionan: raw con red
# puede bind 0.0.0.0/:: y connect a otra
# IP de la familia. La plantilla sigue
# clavando destino; el kernel exige familia
# coherente. process_vm pid tampoco se
# puede clavar a self en BPF: lo contiene
# el pid namespace de compuerta/servicio.
# Base v193:
# familia sockaddr clavada en socket():
# domain es argumento escalar (args[0],
# offset 16 en seccomp_data) y BPF si lo
# ve. red/externa->{2 AF_INET},
# red6/externa6->{10 AF_INET6}; AF_UNIX,
# AF_NETLINK y demas caen a EPERM. El
# puntero sockaddr de bind/connect NO se
# inspecciona (BPF no lee memoria sin
# TOCTOU): la familia queda clavada al
# crear el socket y el kernel exige que
# sockaddr sea de esa misma familia.
# Sin capacidad de red socket no entra
# en la allowlist; si entra a mano pero
# capacidades es None o no trae red,
# fail-closed: socket siempre EPERM.
# Base v187:
# GPT v186: el filtro solo aceptaba arch
# x86_64 (0xC000003E); en ARM64 todo caia
# a errno (fail-closed pero roto). Ahora
# arch y numeros por arquitectura, con
# deteccion del host por defecto.
# Base v185: fall-through BPF cerrado
# (auditor v184). Base v184 seccomp por
# capacidad/argumentos. Sin emojis.
# open/openat/openat2: BPF inspecciona
# flags; sin capacidad de escritura solo
# O_RDONLY sin O_CREAT/O_TRUNC/O_APPEND.
# openat2(437) lleva flags tras puntero:
# BPF no puede leer memoria del proceso
# sin TOCTOU; lo cierra Landlock en
# aisla_ayudante (servicio) y ro-bind
# (compuerta).
import platform, struct
SYS_BASE={0,1,3,5,8,9,10,11,12,13,14,59,60,61,158,218,231,273,334}
POR_CAP={
 "disco.leer":{2},"disco.escribir":{2},
 "archivo.leer":{437,17,72},
 "archivo.escribir":{437,18,72,73,74,77},
 "red":{41,42,43,44,48,49,50,51,54,72,7,291,232,233,39,310,311},
 "red6":{41,43,44,48,49,50,51,54,72},
 "red.leer":set(),
 "externa":{41,42,44,72,228,437,7,54,55},
 "externa6":{41,42,44,72,228,437,7,54,55},
 "hilo":{56,202,24},
 "tiempo":{72,228,35,283,286},
 "azar":{318},
}
SYS_COMPILADOR=SYS_BASE|{2,257,21,262,269,87,263,82,264,316,83,258,73,74,75,77,17,18,19,20,39,61,102,104,107,186,247}
# ARM64 (asm-generic): numeros propios.
# arch_prctl(158) no existe: se omite.
SYS_BASE_ARM64={63,64,57,80,62,222,226,215,214,134,135,221,93,260,96,94,99,293}
POR_CAP_ARM64={
 "disco.leer":{56},"disco.escribir":{56},
 "archivo.leer":{437,67,25},
 "archivo.escribir":{437,68,32,82,46,25},
 "red":{198,203,202,206,210,200,201,204,208,25,73,20,22,21,172,270,271},
 "red6":{198,202,206,210,200,201,204,208,25},
 "red.leer":set(),
 "externa":{198,203,206,113,437,25,73,208,209},
 "externa6":{198,203,206,113,437,25,73,208,209},
 "hilo":{220,98,124},
 "tiempo":{25,113,101,85,86},
 "azar":{278},
}
SYS_COMPILADOR_ARM64=SYS_BASE_ARM64|{56,48,78,35,38,34,36,53,32,82,83,45,46,61,17,49,172,160,107,178,435}
ESCRITURA={"disco.escribir","archivo.escribir"}
# Porton familia mensaje (v199): destino/
# origen tras puntero msg_name no lo lee BPF.
# Solo ausente o notify-emulada declarada;
# presente como ALLOW plano reabre destino,
# origen y SCM_RIGHTS sin procedencia.
PELIGROSAS_MENSAJE={
 "x86_64":{"sendmsg":46,"recvmsg":47,
  "recvmmsg":299,"sendmmsg":307,
  "recvfrom":45},
 "aarch64":{"sendmsg":211,"recvmsg":212,
  "recvmmsg":243,"sendmmsg":269,
  "recvfrom":207}}
NOTIFY_EMULADO_MENSAJE=frozenset()
def violaciones_porton_mensaje(
        notify=NOTIFY_EMULADO_MENSAJE):
    conjuntos={
     "x86_64":dict(POR_CAP,
      base=SYS_BASE,compilador=SYS_COMPILADOR),
     "aarch64":dict(POR_CAP_ARM64,
      base=SYS_BASE_ARM64,
      compilador=SYS_COMPILADOR_ARM64)}
    fuera=[]
    for arch,por_cap in conjuntos.items():
        for cap,syscalls in por_cap.items():
            for nombre,nr in \
                    PELIGROSAS_MENSAJE[arch].items():
                if nr in syscalls and \
                        (arch,nombre) not in notify:
                    fuera.append(
                        f"{arch}/{cap}/{nombre}={nr}")
    return fuera

# Familia socket por capacidad (v193).
FAMILIAS_POR_CAP={"red":{2},"externa":{2},
 "red6":{10},"externa6":{10}}
NR_SOCKET={"x86_64":41,"aarch64":198}
def familias_para(capacidades):
    f=set()
    for c in capacidades or ():
        f|=FAMILIAS_POR_CAP.get(c,set())
    return sorted(f)
# O_ACCMODE|O_CREAT|O_TRUNC|O_APPEND
MASCARA_ESCRITURA=3|64|512|1024
AUDIT_ARCH={"x86_64":0xC000003E,"aarch64":0xC00000B7}
def arch_host():
    m=platform.machine().lower()
    if m in ("aarch64","arm64"): return "aarch64"
    if m in ("x86_64","amd64"): return "x86_64"
    raise ValueError(f"arch host seccomp desconocida: {m}")
def _norm_arch(arch):
    if arch is None: return arch_host()
    a=str(arch).lower()
    if a in ("aarch64","arm64"): return "aarch64"
    if a in ("x86_64","amd64"): return "x86_64"
    raise ValueError(f"arch seccomp desconocida: {arch}")
def syscalls_para(capacidades,arch=None):
    if _norm_arch(arch)=="aarch64":
        p=set(SYS_BASE_ARM64)
        for c in capacidades: p|=POR_CAP_ARM64.get(c,set())
        return sorted(p)
    p=set(SYS_BASE)
    for c in capacidades: p|=POR_CAP.get(c,set())
    return sorted(p)
def syscalls_compilador(arch=None):
    if _norm_arch(arch)=="aarch64":
        return sorted(SYS_COMPILADOR_ARM64)
    return sorted(SYS_COMPILADOR)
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
def longitudes_para(capacidades):
    caps=set(capacidades or ())
    bind=sorted(({16} if "red" in caps else set())
                | ({28} if "red6" in caps else set()))
    connect=sorted(
        ({16} if caps & {"red","externa"} else set())
        | ({28} if "externa6" in caps else set()))
    return bind,connect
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
        ins.append((0x54,0,0,MASCARA_ESCRITURA))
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
def filtro_seccomp(permitidas,capacidades=None,arch=None,
                   longitudes_bind=None,
                   longitudes_connect=None):
    arch=_norm_arch(arch)
    permitidas=sorted(set(permitidas))
    solo_lectura=capacidades is not None and not (set(capacidades)&ESCRITURA)
    chequeos={}
    if solo_lectura:
        if 2 in permitidas: chequeos[2]=("flags",24)
        if 257 in permitidas: chequeos[257]=("flags",32)
        if arch=="aarch64" and 56 in permitidas:
            chequeos[56]=("flags",32)
    nr=NR_RED[arch]
    if longitudes_bind is None or longitudes_connect is None:
        lb,lc=longitudes_para(capacidades)
        if longitudes_bind is None: longitudes_bind=lb
        if longitudes_connect is None: longitudes_connect=lc
    if nr["socket"] in permitidas:
        chequeos[nr["socket"]]=("socket",familias_para(capacidades))
    if nr["bind"] in permitidas:
        chequeos[nr["bind"]]=("sockaddr",sorted(set(longitudes_bind)))
    if nr["connect"] in permitidas:
        chequeos[nr["connect"]]=("sockaddr",sorted(set(longitudes_connect)))
    for nombre,tipo in (("sendto","sendto"),
                        ("setsockopt","setsockopt"),
                        ("getsockopt","getsockopt"),
                        ("accept","accept"),
                        ("listen","listen"),
                        ("shutdown","shutdown"),
                        ("fcntl","fcntl")):
        if nr[nombre] in permitidas:
            chequeos[nr[nombre]]=(tipo,None)
    if nr["poll"] in permitidas:
        chequeos[nr["poll"]]=("poll","ppoll" if arch=="aarch64" else "poll")
    for nombre in ("process_vm_readv","process_vm_writev"):
        if nr[nombre] in permitidas:
            chequeos[nr[nombre]]=("process_vm",None)
    bloques={nr_: _bloque_chequeo(tipo,dato)
             for nr_,(tipo,dato) in chequeos.items()}
    def tamano(nr_):
        return sum(1 for x in bloques[nr_] if len(x)>1)
    n=len(permitidas); base=4; orden=sorted(chequeos)
    inicios={}; pos=base+n+1
    for nr_ in orden:
        inicios[nr_]=pos; pos+=tamano(nr_)
    errno_i=pos; allow_i=errno_i+1
    ins=[(0x20,0,0,4),(0x15,1,0,AUDIT_ARCH[arch]),(0x06,0,0,0x80000000),(0x20,0,0,0)]
    for i,nr_ in enumerate(permitidas):
        destino=inicios[nr_] if nr_ in chequeos else allow_i
        ins.append((0x15,destino-(base+i)-1,0,nr_))
    ins.append((0x05,0,0,errno_i-(base+n)-1))
    for nr_ in orden:
        bloque=_resuelve_bloque(bloques[nr_],len(ins),allow_i,errno_i)
        assert len(ins)==inicios[nr_]
        ins.extend(bloque)
    ins.append((0x06,0,0,0x00050001))
    ins.append((0x06,0,0,0x7FFF0000))
    assert len(ins)==allow_i+1
    assert all(0<=jt<=255 and 0<=jf<=255 for _,jt,jf,_ in ins)
    return b"".join(struct.pack("HBBI",*x) for x in ins)
