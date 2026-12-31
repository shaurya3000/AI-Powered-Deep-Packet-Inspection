"""Offline fixtures for hostname attribution. Never sends packets."""
from generate_sample import packet, tls, write_capture, ROOT
import dns.message
import dns.rrset

CLIENT='192.0.2.10'
SERVER='203.0.113.8'
RESOLVER='198.51.100.53'

def split(payload=None):
    data=payload or tls('r1.googlevideo.com')
    return [packet(CLIENT,SERVER,50000,443,data[:23],seq=1),
            packet(CLIENT,SERVER,50000,443,data[23:],seq=24)]

def lookup(name='www.youtube.com',ttl=60):
    q=dns.message.make_query(name,'A',id=7)
    r=dns.message.make_response(q)
    r.answer.append(dns.rrset.from_text(name+'.',ttl,'IN','A',SERVER))
    return [packet(CLIENT,RESOLVER,41000,53,q.to_wire(),17),
            packet(RESOLVER,CLIENT,53,41000,r.to_wire(),17)]

def initial(v2=False):
    # Synthetic public header with placeholder contents. No session or secret keys.
    prefix=bytes.fromhex('d06b3343cf' if v2 else 'c000000001')
    prefix+=bytes.fromhex('0801020304050607080000')
    n=1200-len(prefix)-2
    return packet(CLIENT,SERVER,51000,443,prefix+(0x4000+n).to_bytes(2,'big')+bytes(n),17)

if __name__=='__main__':
    write_capture(ROOT/'captures/identification.pcap',split()+lookup()+[initial()])
