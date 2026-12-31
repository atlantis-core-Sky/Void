import time
class Pin:
    def __init__(self): self.m={}
    def fija(self,nombre,addr,ttl,ahora=None):
        ahora=ahora or time.time(); pin=self.m.get(nombre)
        if pin is not None and ahora<pin[1] and pin[0]!=addr: return False
        self.m[nombre]=(addr,ahora+ttl); return True
    def permite(self,nombre,addr,destino_firmado=None,ahora=None):
        ahora=ahora or time.time()
        if destino_firmado is not None: return addr==destino_firmado
        pin=self.m.get(nombre)
        return pin is not None and ahora<pin[1] and addr==pin[0]
if __name__=="__main__":
    p=Pin(); p.fija("api","8.8.8.8",60,ahora=100)
    print("primera",p.permite("api","8.8.8.8",ahora=110),"segunda distinta",p.permite("api","1.1.1.1",ahora=110))
    print("expirada",p.permite("api","8.8.8.8",ahora=200),"firmado exacto",p.permite("api","1.1.1.1",destino_firmado="1.1.1.1",ahora=200))
