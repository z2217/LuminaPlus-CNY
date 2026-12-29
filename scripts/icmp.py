import ctypes as c,socket,struct
dll=c.WinDLL('iphlpapi',use_last_error=True)
dll.IcmpCreateFile.restype=c.c_void_p
def addr(ip):
    return int.from_bytes(socket.inet_aton(ip),'little')
def probe(handle,src,dst,ttl):
    options=c.create_string_buffer(bytes([ttl]),16)
    buf=c.create_string_buffer(512)
    count=dll.IcmpSendEcho2Ex(handle,None,None,None,c.c_uint(addr(src)),c.c_uint(addr(dst)),b'route',5,options,buf,len(buf),700)
    if count:
        return socket.inet_ntoa(buf.raw[:4]),struct.unpack_from('<I',buf.raw,4)[0]
    return None,c.get_last_error()
