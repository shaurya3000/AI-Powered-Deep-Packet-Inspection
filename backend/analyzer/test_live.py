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
