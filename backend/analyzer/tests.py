from pathlib import Path
from django.test import TestCase, Client
from django.core.files.uploadedfile import SimpleUploadedFile
from .models import Report
ROOT=Path(__file__).resolve().parents[2]
def sample():return SimpleUploadedFile('sample.pcap',(ROOT/'captures/sample.pcap').read_bytes())
class DashboardTests(TestCase):
    def test_dashboard_and_report(self):
        self.assertEqual(self.client.get('/').status_code,200)
        r=self.client.post('/',{'capture':sample(),'action':'analyze'},follow=True)
        self.assertContains(r,'sample.pcap');self.assertEqual(Report.objects.count(),1)
        pk=Report.objects.get().pk;self.assertEqual(self.client.get(f'/reports/{pk}/download/').status_code,200)
        self.assertEqual(self.client.post(f'/reports/{pk}/delete/').status_code,302)
        self.assertEqual(Report.objects.count(),0)
    def test_api(self):
        r=self.client.post('/api/analyze/',{'capture':sample(),'protocol':'TCP'});self.assertEqual(r.status_code,200);self.assertEqual(r.json()['selected_packets'],37)
    def test_export(self):
        r=self.client.post('/',{'capture':sample(),'action':'export','domain':'service.example.test'});self.assertEqual(r.status_code,200);self.assertEqual(r['Content-Type'],'application/vnd.tcpdump.pcap')
    def test_invalid_file(self):
        self.assertEqual(self.client.post('/api/analyze/',{'capture':SimpleUploadedFile('bad.pcap',b'bad')}).status_code,400)
    def test_csrf(self):
        self.assertEqual(Client(enforce_csrf_checks=True).post('/api/analyze/',{'capture':sample()}).status_code,403)
    def test_application_rules(self):
        def demo():
            return SimpleUploadedFile('applications.pcap',(ROOT/'captures/applications.pcap').read_bytes())
        r=self.client.post('/api/analyze/',{'capture':demo(),'block_app':'YouTube, Facebook','lbs':2,'fps':3})
        self.assertEqual(r.json()['selected_packets'],3)
        r=self.client.post('/',{'capture':demo(),'app':'GitHub'},follow=True)
        self.assertContains(r,'GitHub')
        self.assertContains(r,'Applications by packet count')
        self.assertEqual(Report.objects.get().data['selected_packets'],2)

class WorkspaceTests(TestCase):
    def test_preview_does_not_create_report(self):
        page = self.client.get('/')
        self.assertContains(page, 'Sample data')
        self.assertContains(page, 'overview.pcap')
        self.assertFalse(Report.objects.exists())

    def test_overview_selects_latest_and_retains_full_flow_list(self):
        old = Report.objects.create(filename='first.pcap', data={'flows': []})
        latest = Report.objects.create(filename='last.pcap', data={
            'flows': [{'key': f'flow-{i}'} for i in range(101)]
        })
        Report.objects.filter(pk=latest.pk).update(created_at=old.created_at)
        page = self.client.get('/')
        self.assertEqual(page.context['history'][0].pk, latest.pk)
        self.assertNotContains(page, 'Sample data')
        self.assertContains(page, 'flow-100')
        self.assertEqual(page.context['report'].filename, 'last.pcap')
        self.assertEqual(self.client.get(f'/reports/{old.pk}/').context['report'], old)

    def test_script_data_escapes_capture_text(self):
        Report.objects.create(filename='test.pcap', data={'flows': [
            {'key': '</script><script>alert(1)</script>'}
        ]})
        self.assertNotContains(self.client.get('/'), '<script>alert(1)</script>')
