import sys, time
from unittest.mock import patch
from types import SimpleNamespace
from django.test import Client, SimpleTestCase
from . import live
from .analysis import ROOT

TOKEN='a'*48
DEMO=(ROOT/'captures/applications.pcap').read_bytes()
FRAME=DEMO[40:40+int.from_bytes(DEMO[32:36],'little')]

class LiveTests(SimpleTestCase):
    def post(self,action,**params):
        return self.client.post('/api/live/',dict(token=TOKEN,action=action,**params))
    def tearDown(self):
        self.post('clear')
    def test_control(self):
        with patch.object(live.Session,'inspect'):
            self.post('start',source='replay')
            time.sleep(.3)
            first=self.post('pause').json()
            self.assertGreater(first['retained'],0)
            time.sleep(.15)
            self.assertEqual(first['total'],self.post('status').json()['total'])
            self.assertEqual(self.post('resume').json()['state'],'running')
            time.sleep(.25)
            final=self.post('stop').json()
            self.assertGreater(final['total'],first['total'])
            self.assertEqual(final['state'],'stopped')
            self.assertEqual(self.post('export').content[:24],live.HEADER)
            self.assertEqual(self.post('clear').json()['state'],'idle')
    def test_access(self):
        self.assertEqual(Client(enforce_csrf_checks=True).post('/api/live/',{'action':'start'}).status_code,403)
        self.assertEqual(self.client.post('/api/live/',{},REMOTE_ADDR='192.0.2.5').status_code,403)
        self.assertEqual(self.client.get('/api/live/').status_code,405)
        with patch.object(live,'devices',return_value={'key':(None,{'192.0.2.1'})}):
            self.assertEqual(self.post('start',source='key').status_code,400)
            self.assertEqual(self.post('start',source='unknown',authorized='yes').status_code,400)
    def test_session_isolation(self):
        with patch.object(live.Session,'inspect'):
            self.post('start',source='replay')
            self.assertEqual(self.client.post('/api/live/',{'action':'stop','token':'b'*48}).json()['state'],'idle')
            self.assertEqual(self.post('start',source='replay').status_code,409)
    def test_buffer(self):
        s=live.Session('fake',TOKEN)
        s.add(FRAME,1,{'192.0.2.88'})
        self.assertEqual(s.total,0)
        with patch.object(live,'MAX_FRAMES',2):
            for _ in range(4):s.add(FRAME,2,{'192.0.2.1'})
        self.assertEqual((s.total,len(s.frames),s.evicted),(4,2,2))
        self.assertGreater(s.status()['up'],0)
        s.seen-=31
        self.assertFalse(s.active())
    def test_driver_contract(self):
        s=live.Session('fake',TOKEN)
        class Packet:
            original=FRAME
            time=1.5
        class Driver:
            use_pcap=True
            def L2listen(self,**kwargs):
                assert kwargs==dict(iface='adapter',promisc=False,filter='ip and (host 192.0.2.1)')
                return self
            def close(self): self.closed=True
        def read(**kwargs):
            kwargs['prn'](Packet())
            s.end()
        driver=Driver()
        with patch.dict(sys.modules,{'scapy.all':SimpleNamespace(conf=driver,sniff=read,Ether=Packet)}):
            live.native(s,'adapter',{'192.0.2.1'})
        self.assertEqual(s.total,1)
        self.assertTrue(driver.closed)

    def test_selected_buffer(self):
        self.assertEqual(self.post('start',source='replay',buffer_mib='999').status_code,400)
        with patch.object(live.Session,'inspect'):
            r=self.post('start',source='replay',buffer_mib='16')
            self.assertEqual(r.json()['buffer_mib'],16)

class AccountingTests(SimpleTestCase):
    def setUp(self):
        self.s = live.Session('fake', TOKEN)

    def add(self, count, frame=FRAME):
        for i in range(count):
            self.s.add(frame, 100+i/10000, {'192.0.2.1'})

    def check_counts(self, total):
        status = self.s.status()
        self.assertEqual(status['total'], total)
        for name in ('session_apps', 'session_protocols'):
            self.assertEqual(sum(status[name].values()), total)
        return status

    def test_overlap_4820_stop_and_pause(self):
        self.add(3000)
        self.s.inspect_window()
        self.add(1820)
        self.assertEqual(self.check_counts(4820)['pending'], 1820)
        self.s.state='paused'
        self.add(20)
        self.s.inspect_window()
        self.s.end()
        self.s.inspect_window()
        final = self.check_counts(4820)
        self.assertEqual(final['session_apps'], {'GitHub':4820})
        self.assertEqual(final['session_protocols'], {'TCP':4820})

    def test_eviction_and_unparsed(self):
        with patch.object(live,'MAX_FRAMES',3):
            self.add(4)
            self.s.inspect_window()
            self.add(1,FRAME[:34])
            self.s.inspect_window()
        result=self.check_counts(5)
        self.assertEqual(result['session_apps'],{'GitHub':3,'Unparsed':1,'Missed before analysis':1})
        with patch.object(live,'WINDOW',0):
            self.s.inspect_window()
        self.assertEqual(self.check_counts(5)['session_apps'],result['session_apps'])

    def test_add_during_analysis(self):
        self.add(2)
        def delayed(*args,**kwargs):
            self.add(3)
            return original(*args,**kwargs)
        original=live.analyze
        with patch.object(live,'analyze',side_effect=delayed):
            self.s.inspect_window()
        self.assertEqual(self.check_counts(5)['pending'],3)
        self.s.inspect_window()
        self.assertEqual(self.check_counts(5)['session_protocols'],{'TCP':5})

    def test_stop_on_failure(self):
        self.add(3)
        self.s.end()
        with patch.object(live,'analyze',side_effect=RuntimeError),patch.object(self.s.discard,'wait'):
            self.s.inspect()
        self.assertEqual(self.check_counts(3)['session_apps'],{'Analysis failed':3})

    def test_mixed_session(self):
        with patch.object(sys, "path", [str(ROOT/"scripts"), *sys.path]):
            from generate_sample import packet, tls, dns
        src='192.0.2.1'
        dest='203.0.113.88'
        lookup=packet(src,dest,40000,53,dns('sample.test'),17)
        web=packet(src,dest,50123,443,tls('web.whatsapp.com'))
        for _ in range(2):
            self.add(1500)
            self.add(750,lookup)
            self.s.inspect_window()
        self.add(319,web)
        self.add(1,FRAME[:34])
        self.s.end()
        self.s.inspect_window()
        result=self.check_counts(4820)
        self.assertEqual(result['session_protocols'],{'TCP':3319,'UDP':1500,'Unparsed':1})
        self.assertEqual(result['session_apps'],{'GitHub':3000,'DNS (port)':1500,'WhatsApp':319,'Unparsed':1})

    def test_stop_after_long_pause(self):
        self.add(4)
        with patch.object(live,'current',self.s):
            def issue(action):
                response=self.client.post('/api/live/',dict(token=TOKEN,action=action))
                self.assertEqual(response.status_code,200)
            issue('pause')
            with patch.object(live.time,'monotonic',return_value=time.monotonic()+30):
                issue('stop')
                self.s.inspect_window()
                self.assertEqual(self.s.snapshot(True),self.s.snapshot())
                self.assertEqual(self.check_counts(4)['session_apps'],{'GitHub':4})

    def test_tunnel_window_and_session_totals(self):
        raw=(ROOT/'captures/vpn.pcap').read_bytes()
        pos=24
        while pos<len(raw):
            length=int.from_bytes(raw[pos+8:pos+12],'little')
            self.add(1,raw[pos+16:pos+16+length])
            pos+=16+length
        self.s.inspect_window()
        self.s.inspect_window()
        status=self.check_counts(15)
        self.assertEqual(status['summary']['vpn']['flows'],5)
        self.assertEqual(status['session_apps']['WireGuard'],6)
