import threading
class Tabla:
    def __init__(self): self.lock=threading.Lock(); self.m={}
    def abre(self,fd,owner):
        with self.lock:
            gen=self.m.get(fd,("x",0))[1]+1; self.m[fd]=(owner,gen); return gen
    def cierra(self,fd,owner,gen):
        with self.lock:
            if self.m.get(fd)!=(owner,gen): return False
            del self.m[fd]; return True
    def vivo(self,fd,owner,gen):
        with self.lock: return self.m.get(fd)==(owner,gen)
if __name__=="__main__":
    t=Tabla(); g=t.abre(7,"padre")
    print("ajeno cierra",t.cierra(7,"hilo",g),"padre vivo",t.vivo(7,"padre",g))
    print("gen vieja cierra",t.cierra(7,"padre",g-1),"padre vivo",t.vivo(7,"padre",g))
    print("dueno cierra",t.cierra(7,"padre",g),"vivo",t.vivo(7,"padre",g))
