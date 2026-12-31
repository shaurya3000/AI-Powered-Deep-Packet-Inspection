import tempfile, unittest
from pathlib import Path
from test_engine import report
from generate_sample import write_capture, packet, tls
from identity_demo import split,lookup,initial,CLIENT,SERVER
from analyzer.identity import Identity

class IdentificationTests(unittest.TestCase):
    def check_rows(self,frames,state=None,*flags):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'fixture.pcap'
            write_capture(path,frames)
            r=report(path,*flags)
            (state or Identity()).apply(r,path)
            return r

    def test_reordered_and_retransmitted(self):
        a,b=split()
        r=self.check_rows([b,a,a],None,'--block-app','YouTube')
        self.assertEqual(r['blocked_packets'],3)
        self.assertIn('reassembled',r['flows'][0]['identity']['basis'])

    def test_gap_is_not_filled(self):
        a,b=split()
        self.assertFalse(self.check_rows([a])['flows'][0]['services'])
        bad=packet(CLIENT,SERVER,50000,443,tls('r1.googlevideo.com')[23:],seq=25)
        self.assertFalse(self.check_rows([a,bad])['flows'][0]['services'])

    def test_multiple_records(self):
        data=tls('www.youtube.com')[5:]
        enc=lambda b:b'\x16\x03\x03'+len(b).to_bytes(2,'big')+b
        r=self.check_rows(split(enc(data[:15])+enc(data[15:])))
        self.assertEqual(r['applications'],{'YouTube':2})

    def test_http(self):
        r=self.check_rows(split(b'GET / HTTP/1.1\r\nHost: www.github.com\r\n\r\n'))
        self.assertEqual(r['applications'],{'GitHub':2})

    def test_dns_is_only_an_estimate(self):
        r=self.check_rows(lookup()+[initial()],None,'--block-app','YouTube')
        f=r['flows'][-1]
        self.assertIn('QUIC v1',f['application'])
        self.assertEqual(f['identity']['label'],'YouTube (DNS estimate)')
        self.assertEqual(r['blocked_packets'],0)

    def test_ambiguous_dns(self):
        r=self.check_rows(lookup()+lookup('www.google.com')+[initial(True)])
        self.assertEqual(r['flows'][-1]['identity']['label'],'QUIC v2 (Initial)')
        self.assertIn('ambiguous',r['flows'][-1]['identity']['basis'])

    def test_unmatched_and_expired_dns(self):
        for frames in [lookup()[1:]+[initial()],lookup(ttl=0)+[initial()]]:
            self.assertNotIn('YouTube (DNS estimate)',self.check_rows(frames)['applications'])

    def test_session_memory_and_expiry(self):
        state=Identity()
        r=self.check_rows(split(),state)
        f=r['flows'][0]
        f.update(domains=[],services=[],application='HTTPS (port)')
        f['last_seen']+=20
        state.apply(r,None)
        self.assertEqual(f['identity']['label'],'YouTube')
        f['last_seen']+=91
        state.apply(r,None)
        self.assertEqual(f['identity']['label'],'HTTPS (port)')

    def test_no_carry_over_after_syn(self):
        state=Identity()
        r=self.check_rows(split(),state)
        f=r['flows'][0]
        f.update(domains=[],services=[],application='HTTPS (port)',syn=True)
        f['last_seen']+=1
        state.apply(r,None)
        self.assertEqual(f['identity']['label'],'HTTPS (port)')
