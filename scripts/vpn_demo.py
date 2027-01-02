"""Generate synthetic outer headers using documentation addresses."""
import struct
from generate_sample import ROOT, packet, write_capture, checksum

def frames():
    def udp(host,port,data):
        return packet('192.0.2.1','203.0.113.'+str(host),50000+host,port,data,17)
    wg=struct.pack('<II',1,123)+bytes(140)
    reset=bytes([56])+b'12345678'+bytes(5)
    ike=struct.pack('!QQBBBBII',12345,0,33,32,34,8,0,32)+bytes.fromhex('00000004')
    esp=struct.pack('!II',1234,1)+bytes(32)
    raw=bytearray(udp(4,4500,esp)[:34])+esp
    raw[23]=50
    raw[16:18]=struct.pack('!H',20+len(esp))
    raw[24:26]=bytes(2)
    raw[24:26]=struct.pack('!H',checksum(raw[14:34]))
    out=[udp(1,29310,wg),udp(2,1194,reset),udp(3,500,ike),bytes(raw)]
    for i in range(5):
        out.append(udp(1,29310,struct.pack('<IIQ',4,4321,i)+bytes(64)))
        out.append(udp(5,4500,struct.pack('!II',999,i+1)+bytes(40)))
    out.append(udp(6,51820,b'ordinary UDP on a common VPN port'))
    return out

if __name__=='__main__':
    write_capture(ROOT/'captures/vpn.pcap',frames())
