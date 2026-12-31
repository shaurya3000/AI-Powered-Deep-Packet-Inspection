"""Generate synthetic, non-sensitive Ethernet PCAP fixtures with documentation IPs."""
from pathlib import Path
import socket, struct
ROOT = Path(__file__).resolve().parents[1]
def checksum(data):
    if len(data)%2: data+=b'\0'
    total=sum(struct.unpack('!%dH'%(len(data)//2),data))
    while total>>16: total=(total&65535)+(total>>16)
    return (~total)&65535

def packet(src,dst,sp,dp,payload=b'',proto=6,seq=1):
    s,d=socket.inet_aton(src),socket.inet_aton(dst)
    if proto==6:
        transport=struct.pack('!HHIIBBHHH',sp,dp,seq,1,0x50,0x18,8192,0,0)+payload
        offset=16
    else:
        transport=struct.pack('!HHHH',sp,dp,8+len(payload),0)+payload
        offset=6
    chk=checksum(s+d+struct.pack('!BBH',0,proto,len(transport))+transport)
    transport=transport[:offset]+struct.pack('!H',chk or 65535)+transport[offset+2:]
    header=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(transport),1,0,64,proto,0,s,d)
    header=header[:10]+struct.pack('!H',checksum(header))+header[12:]
    return bytes.fromhex('0200000000020200000000010800')+header+transport

def dns(name):
    labels=b''.join(bytes([len(part)])+part.encode('ascii') for part in name.split('.'))+b'\0'
    return struct.pack('!6H',1,0x0100,1,0,0,0)+labels+struct.pack('!HH',1,1)

def tls(name):
    host=name.encode('ascii'); entry=b'\0'+struct.pack('!H',len(host))+host
    sni=struct.pack('!H',len(entry))+entry
    ext=struct.pack('!HH',0,len(sni))+sni
    body=b'\x03\x03'+bytes(range(32))+b'\0'+b'\x00\x02\x13\x01'+b'\x01\0'+struct.pack('!H',len(ext))+ext
    handshake=b'\x01'+len(body).to_bytes(3,'big')+body
    return b'\x16\x03\x01'+struct.pack('!H',len(handshake))+handshake

def frames():
    out=[]
    for i in range(24):
        sport=40000+i
        out.append(packet('192.0.2.10','198.51.100.53',sport,53,dns(f'node{i}.example.test'),17))
        out.append(packet('198.51.100.53','192.0.2.10',53,sport,b'\0'*12,17))
    out.extend([packet('192.0.2.10','203.0.113.20',50000,443,tls('service.example.test')),
                packet('203.0.113.20','192.0.2.10',443,50000,b'\x17\x03\x03\x00\x02xx')])
    for i in range(35):
        out.append(packet('192.0.2.99','203.0.113.40',55000,80,b'x'*1000,seq=1+1000*i))
    out.append(b'\0'*8)  # intentionally malformed frame, counted as skipped
    return out

def write_capture(path, records, order='<', nano=False):
    with open(path,'wb') as f:
        f.write(struct.pack(order+'IHHIIII',0xa1b23c4d if nano else 0xa1b2c3d4,2,4,0,0,65535,1))
        for i,data in enumerate(records):
            f.write(struct.pack(order+'IIII',1700000000+i//10,(i%10)*(100_000_000 if nano else 100_000),len(data),len(data)))
            f.write(data)
if __name__=='__main__':
    path=ROOT/'captures'/'sample.pcap'; write_capture(path,frames()); print(path)
