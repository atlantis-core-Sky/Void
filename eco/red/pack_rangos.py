import ipaddress
def pack_llave_externa_ok(ip):
    try: a=ipaddress.ip_address(ip)
    except Exception: return False
    if a.version!=4: return False
    return not (a.is_loopback or a.is_private or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved or a in ipaddress.ip_network("100.64.0.0/10"))
def pack_llave_externa6_ok(ip):
    try: a=ipaddress.ip_address(ip)
    except Exception: return False
    if a.version!=6: return False
    if a.ipv4_mapped or a.sixtofour or a.teredo: return False
    return not (a.is_loopback or a.is_private or a.is_link_local or a.is_multicast or a.is_unspecified or a.is_reserved or a in ipaddress.ip_network("64:ff9b::/96") or a in ipaddress.ip_network("2001:db8::/32") or a in ipaddress.ip_network("fec0::/10") or a in ipaddress.ip_network("2001:20::/28") or a in ipaddress.ip_network("3fff::/20"))
if __name__=="__main__":
    v4=["127.0.0.2","127.1.2.3","10.0.0.1","192.168.1.1","169.254.169.254","0.0.0.0","224.0.0.1","255.255.255.255","0.1.2.3","8.8.8.8"]
    v6=["fc00::1","fd00::1","2001:db8::1","64:ff9b::7f00:1","2002:7f00:1::1","::","::ffff:127.0.0.1","fe80::1","fec0::1","ff02::1","::127.0.0.1","2606:4700:4700::1111"]
    print("v4 veto",sum(not pack_llave_externa_ok(x) for x in v4[:-1]),"/9 control publico pasa",pack_llave_externa_ok(v4[-1]))
    print("v6 veto",sum(not pack_llave_externa6_ok(x) for x in v6[:-1]),"/11 control publico pasa",pack_llave_externa6_ok(v6[-1]))
