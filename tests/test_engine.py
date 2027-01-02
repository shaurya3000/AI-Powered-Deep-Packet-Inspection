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

def setUpModule():
    subprocess.run([sys.executable,str(ROOT/'scripts/build_engine.py')],check=True)

class EngineTests(unittest.TestCase):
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


class TunnelTests(unittest.TestCase):
    def inspect(self,records):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'demo.pcap'
            write_capture(path,records)
            return report(path)

    def test_shortened_udp_is_not_a_handshake(self):
        from generate_sample import packet
        data=packet('192.0.2.1','203.0.113.1',50444,51820,bytes.fromhex('0100000001000000')+bytes(160),17)
        self.assertNotIn('tunnel',self.inspect([data[:42+148]])['flows'][0])

    def test_counters_are_directional(self):
        import struct
        from generate_sample import packet
        def frame(reverse,key,seq,port):
            a,b='192.0.2.1','203.0.113.1'
            endpoints=(b,a,port,53000) if reverse else (a,b,53000,port)
            payload=(struct.pack('!II',key,seq) if port==4500 else struct.pack('<IIQ',4,key,seq))
            return packet(*endpoints,payload+bytes(48),17)
        for port,name in [(4500,'Possible IPsec NAT-T'),(20445,'WireGuard')]:
            with self.subTest(port=port):
                mixed=[frame(i%2,500,i,port) for i in range(3)]
                self.assertNotIn('tunnel',self.inspect(mixed)['flows'][0])
                reverse=[frame(False,500,1,port)]+[frame(True,700,i,port) for i in range(3)]
                self.assertEqual(self.inspect(reverse)['applications'],{name:4})

    def test_new_counter_after_rekey(self):
        from generate_sample import packet
        import struct
        data=[packet('192.0.2.1','203.0.113.1',53000,10203,
                struct.pack('<IIQ',4,key,i)+bytes(32),17) for i,key in enumerate([500,700,700,700])]
        self.assertEqual(self.inspect(data)['applications'],{'WireGuard':4})

    def test_vpn_demo_and_export(self):
        from django.core.files.uploadedfile import SimpleUploadedFile
        raw=(ROOT/'captures/vpn.pcap').read_bytes()
        data,out=analyze(SimpleUploadedFile('demo.pcap',raw),options={'app':'WireGuard'},export=True)
        self.assertEqual(data['vpn']['flows'],5)
        self.assertEqual(data['vpn']['packets'],14)
        self.assertEqual(data['ids']['scored'],1)
        self.assertEqual(data['selected_packets'],6)
        self.assertEqual(data['applications'],{'WireGuard':6,'UDP':1,'OpenVPN':1,
            'IPsec / IKEv2':1,'IPsec ESP':1,'Possible IPsec NAT-T':5})
        self.assertEqual(sum(data['protocols'].values()),15)
        self.assertTrue(all('prediction' not in f for f in data['flows'] if 'tunnel' in f))
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'export.pcap'
            p.write_bytes(out)
            self.assertEqual(report(p)['total_packets'],6)

    def test_no_port_only_matches(self):
        from generate_sample import packet
        records=[packet('192.0.2.1','203.0.113.7',30001,port,b'ordinary data here',17)
                 for port in (443,1194,51820,500,4500)]
        self.assertFalse(any('tunnel' in f for f in self.inspect(records)['flows']))

    def test_counter_and_truncated_headers(self):
        from vpn_demo import frames
        records=frames()
        self.assertFalse(any('tunnel' in f for f in self.inspect([records[4]]*5+[records[0][:55],records[2][:62]])['flows']))
        self.assertEqual(self.inspect(records[4:14:2])['applications'],{'WireGuard':5})

    def test_tcp_reset_and_ike_nat(self):
        from generate_sample import packet
        from vpn_demo import frames
        a,b=frames()[1:3]
        data=self.inspect([packet('192.0.2.1','203.0.113.7',30001,443,bytes([0,14])+a[42:]),
            packet('192.0.2.1','203.0.113.7',30002,4500,bytes(4)+b[42:],17)])
        self.assertEqual(data['applications'],{'OpenVPN':1,'IPsec / IKEv2':1})

    def test_mismatched_model_labels_do_not_produce_scores(self):
        from analyzer import tunnels
        from unittest.mock import patch
        data=report(ROOT/'captures/vpn.pcap')
        n=len(tunnels.FEATURES)
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/'test.json'
            path.write_text(json.dumps(dict(features=tunnels.FEATURES,labels=['direct','vpn','vpn/video'],
                mean=[0]*n,scale=[1]*n,weights=[[0]*n],bias=[42])))
            with patch.object(tunnels,'MODEL',path):
                tunnels.summarize(data)
            self.assertEqual(data['vpn']['model'],'Local model unavailable')
            self.assertEqual(data['vpn']['flows'],5)
            self.assertFalse(any('traffic_estimate' in f for f in data['flows']))

    def test_optional_model(self):
        from train_tunnel import fit
        from analyzer.tunnels import estimate
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            rows=['report,key,label,split,session']
            for split,n in [('train',10),('test',11)]:
                flows=[]
                for i,label in enumerate(['direct','vpn/video','vpn/voice']):
                    flows.append(dict(key=str(i),directional=[n,6,n*100*(i+1),200,100*(i+1),50],
                        packets=n+6,duration_seconds=i+1,max_gap_us=n,protocol='UDP'))
                    rows.append(f'{split}.json,{i},{label},{split},{split}')
                (root/(split+'.json')).write_text(json.dumps({'flows':flows}))
            manifest=root/'labels.csv'
            manifest.write_text('\n'.join(rows))
            output=root/'weights.json'
            self.assertIn('macro avg',fit(manifest,output))
            estimate(flows,output)
            self.assertTrue(all(0<=f['traffic_estimate']['vpn_score']<=1 for f in flows))
            manifest.write_text('\n'.join(rows).replace(',test,test',',test,train'))
            with self.assertRaises(ValueError):
                fit(manifest,output)

if __name__ == '__main__':
    unittest.main()
