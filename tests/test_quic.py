import unittest,tempfile
from pathlib import Path
from test_engine import report
from generate_sample import packet,tls,write_capture
from cryptography.hazmat.primitives import hashes,hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def fixture(v2=False):
    dcid=bytes.fromhex('8394c8f03e515708')
    salt=bytes.fromhex('0dede3def700a6db819381be6e269dcbf9bd2ed9' if v2 else '38762cf7f55934b34d179ae6a4c80cadccbb7f0a')
    h=hmac.HMAC(salt,hashes.SHA256());h.update(dcid);initial=h.finalize()
    def expand(k,label,n):
        l=b'tls13 '+label.encode();return HKDFExpand(algorithm=hashes.SHA256(),length=n,info=n.to_bytes(2,'big')+bytes([len(l)])+l+b'\0').derive(k)
    secret=expand(initial,'client in',32);p='quicv2 ' if v2 else 'quic '
    key,iv,hp=[expand(secret,p+s,n) for s,n in [('key',16),('iv',12),('hp',16)]]
    hello=tls('r1.googlevideo.com')[5:];plain=b'\x06\x00'+(0x4000+len(hello)).to_bytes(2,'big')+hello
    header=bytes.fromhex('d06b3343cf' if v2 else 'c000000001')+bytes([8])+dcid+b'\x00\x00'
    plain+=bytes(1200-len(header)-2-1-16-len(plain));header+=(0x4000+1+len(plain)+16).to_bytes(2,'big');pn=len(header);header+=b'\x00'
    wire=bytearray(header+AESGCM(key).encrypt(iv,plain,header));mask=Cipher(algorithms.AES(hp),modes.ECB()).encryptor().update(bytes(wire[pn+4:pn+20]));wire[0]^=mask[0]&15;wire[pn]^=mask[1];return wire
class QuicTests(unittest.TestCase):
    def check(self,v2,tamper=False):
        wire=fixture(v2)
        if tamper:wire[-1]^=1
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'q.pcap';write_capture(path,[packet('192.0.2.10','203.0.113.8',51000,443,bytes(wire),17)])
            f=report(path)['flows'][0]
            self.assertEqual(f['services'],[] if tamper else ['YouTube'])
            if not tamper:self.assertIn('TLS SNI',f['application'])
    def test_v1(self):self.check(False)
    def test_v2(self):self.check(True)
    def test_authentication(self):self.check(False,True)
