def permite_bind(familia, addr, clase, destino_firmado=None):
    if familia=="AF_INET":
        if clase=="red": return addr=="127.0.0.1"
        if clase=="externa": return destino_firmado is not None and addr==destino_firmado
    if familia=="AF_INET6":
        if clase=="red6": return addr=="::1"
        if clase=="externa6": return destino_firmado is not None and addr==destino_firmado
    return False
if __name__=="__main__":
    casos=[("AF_INET","127.0.0.1","red",None,True),("AF_INET","0.0.0.0","red",None,False),
           ("AF_INET","192.168.1.5","red",None,False),("AF_INET6","::1","red6",None,True),
           ("AF_INET6","::","red6",None,False),("AF_INET","8.8.8.8","externa",None,False),
           ("AF_INET","8.8.8.8","externa","8.8.8.8",True),("AF_INET","1.1.1.1","externa","8.8.8.8",False)]
    ok=sum(permite_bind(f,a,c,d)==e for f,a,c,d,e in casos)
    print(f"casos {ok}/{len(casos)}")
