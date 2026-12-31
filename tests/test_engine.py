import json, subprocess, tempfile, unittest, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
sys.path.insert(0,str(ROOT/'backend'))
from generate_sample import frames, write_capture
from analyzer.analysis import analyze, score_flows, validate_filters
JAR=ROOT/'engine/target/dpi-engine.jar'
SAMPLE=ROOT/'captures/sample.pcap'

def run(path=SAMPLE,*args):
    return subprocess.run(['java','-jar',str(JAR),str(path),*args],capture_output=True,text=True,encoding='utf-8',check=False)

def report(path=SAMPLE,*args):
    result=run(path,*args)
    if result.returncode: raise AssertionError(result.stderr)
    return json.loads(result.stdout)

class EngineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        subprocess.run([sys.executable,str(ROOT/'scripts/build_engine.py')],check=True)
    def test_sample_counts(self):
        r=report();self.assertEqual((r['total_packets'],r['parsed_packets'],r['flow_count']),(86,85,26)); self.assertEqual(r['protocols'],{'TCP':37,'UDP':48})
    def test_dns_tls_and_bidirectional(self):
        r=report(); flows=r['flows']; dns=next(f for f in flows if 'node0.example.test' in f['domains']); tls=next(f for f in flows if 'service.example.test' in f['domains']);self.assertEqual(dns['packets'],2);self.assertEqual(tls['packets'],2);self.assertEqual(tls['application'],'TLS (SNI)')
    def test_filter_export(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'out.pcap';r=report(SAMPLE,'--domain','service.example.test','--export',str(p));self.assertEqual(r['selected_packets'],2);self.assertEqual(report(p)['total_packets'],2)
    def test_combined_filters(self):
        r=report(SAMPLE,'--ip','192.0.2.10','--protocol','UDP');self.assertEqual(r['selected_packets'],48)
    def test_thread_consistency(self):
        a,b=report(SAMPLE,'--threads','1'),report(SAMPLE,'--threads','4');
        for k in ('threads','worker_packets','elapsed_ms'): a.pop(k);b.pop(k)
        self.assertEqual(a,b)
    def test_endianness_timestamp(self):
        with tempfile.TemporaryDirectory() as d:
            for order in ('>','<'):
                for nano in (True,False):
                    p=Path(d)/'capture.pcap';write_capture(p,frames(),order,nano);self.assertEqual(report(p)['parsed_packets'],85)
    def test_truncated_capture(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad.pcap';p.write_bytes(SAMPLE.read_bytes()[:-1]);self.assertNotEqual(run(p).returncode,0)
    def test_pcapng_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad.pcap';p.write_bytes(bytes.fromhex('0a0d0d0a')+bytes(30));self.assertIn('Only classic PCAP',run(p).stderr)
    def test_empty_capture(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'empty.pcap';write_capture(p,[]);self.assertEqual(report(p)['total_packets'],0)
    def test_bad_options(self):
        self.assertNotEqual(run(SAMPLE,'--threads','0').returncode,0);self.assertNotEqual(run(SAMPLE,'--export',str(SAMPLE)).returncode,0)
    def test_ml(self):
        r=score_flows(report()); self.assertIsInstance(r['anomaly_count'],int); self.assertTrue(all('anomaly_score' in f for f in r['flows'])); self.assertEqual(score_flows({'flows':[]})['anomaly_count'],None)
    def test_python_bridge(self):
        class Upload:
            def chunks(self):yield SAMPLE.read_bytes()
        r,pcap=analyze(Upload(),domain='service.example.test',export=True);self.assertEqual(r['selected_packets'],2);self.assertIsNotNone(pcap)
    def test_filter_validation(self):
        self.assertEqual(validate_filters('192.0.2.10','EXAMPLE.TEST.','udp'),('192.0.2.10','example.test','UDP'))
        with self.assertRaises(ValueError):validate_filters(ip='bad')
        with self.assertRaises(ValueError):validate_filters(domain='bad..name')


class EncodingTests(unittest.TestCase):
    def test_json_uses_utf8_with_windows_default(self):
        result = subprocess.run(
            ['java', '-Dfile.encoding=windows-1252', '-Dstdout.encoding=windows-1252',
             '-jar', str(JAR), str(ROOT / 'captures/quic-identification.pcap')],
            capture_output=True, check=True,
        )
        data = json.loads(result.stdout.decode('utf-8'))
        self.assertEqual(data['applications'], {'YouTube': 2})
        self.assertIn('· TLS SNI', data['flows'][0]['application'])


if __name__ == '__main__':
    unittest.main()
