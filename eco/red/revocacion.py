class Registro:
    def __init__(self): self.vivas=set(); self.revocadas=set()
    def alta(self,k): 
        if k in self.revocadas: return False
        self.vivas.add(k); return True
    def revoca(self,k): self.vivas.discard(k); self.revocadas.add(k)
    def valida(self,k): return k in self.vivas and k not in self.revocadas
if __name__=="__main__":
    r=Registro(); r.alta("A"); r.alta("B"); r.revoca("A")
    print("A valida",r.valida("A"),"B valida",r.valida("B"),"re-alta A",r.alta("A"),"A sigue",r.valida("A"))
