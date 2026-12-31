import unittest, tempfile, sys
from pathlib import Path
from test_engine import report, run, ROOT
from generate_sample import packet, write_capture
from demo import demo
DEMO = ROOT/'captures/applications.pcap'

class UpgradeTests(unittest.TestCase):
    def test_named_services(self):
        r=report(DEMO)
        self.assertEqual(r['applications'],{'GitHub':2,'YouTube':2,'Facebook':1,'TLS (SNI)':1})
        self.assertEqual(r['flows'][0]['application'],'HTTP (Host)')
        self.assertEqual(r['flows'][0]['domains'],['github.com'])
    def test_rules(self):
        r=report(DEMO,'--block-app','youtube','--block-app','FACEBOOK','--block-domain','github')
        self.assertEqual((r['selected_packets'],r['blocked_packets']),(1,5))
        self.assertEqual(report(DEMO,'--app','github')['selected_packets'],2)
        self.assertEqual(report(DEMO,'--app','YouTube','--block-ip','203.0.113.10')['selected_packets'],0)
    def test_invalid(self):
        for flag,v in [('--lbs','0'),('--fps','33'),('--block-ip','400.0.0.1'),('--block-domain','..')]:
            self.assertNotEqual(run(DEMO,flag,v).returncode,0)
    def test_no_false_hosts(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'input.pcap'
            req=b'GET / HTTP/1.1\r\n'
            host=b'Host: github.com\r\n'
            payloads=[req+host,req+host+host+b'\r\n',req+b'\r\n'+host+b'\r\n',b'HTTP/1.1 200 OK\r\n'+host+b'\r\n']
            write_capture(p,[packet('192.0.2.1','203.0.113.10',100+i,80,v) for i,v in enumerate(payloads)])
            self.assertTrue(all(not f['domains'] for f in report(p)['flows']))
    def test_large_ordered_export(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'input.pcap'
            frames=demo()*15000
            write_capture(p,frames)
            a=report(p,'--lbs','1','--fps','1')
            out=Path(d)/'out.pcap'
            b=report(p,str(out),'--lbs','4','--fps','8')
            self.assertEqual(a['flows'],b['flows'])
            self.assertEqual(out.read_bytes(),p.read_bytes())
            self.assertEqual(sum(b['dispatcher_frames']),90000)
            self.assertEqual(sum(b['worker_packets']),90000)
    def test_filtered_order(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'filtered.pcap'
            report(DEMO,str(out),'--block-app','YouTube')
            self.assertEqual([f['source_port'] for f in report(out)['flows']],[3000,3002,3003])
