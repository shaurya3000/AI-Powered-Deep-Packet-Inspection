from django.test import TestCase
from django.core.files.uploadedfile import SimpleUploadedFile
import numpy as np
import xgboost as xgb
from .analysis import ROOT,analyze
from .ids import classifier,evaluation,predict
from .features import FEATURES,from_flow,transform

def sample():
    return SimpleUploadedFile('applications.pcap',(ROOT/'captures/applications.pcap').read_bytes())

class ClassifierTests(TestCase):
    def test_payload_and_timing(self):
        r,_=analyze(sample())
        f=r['flows'][0]
        self.assertEqual(from_flow(f),[200000,1,1,41,27,41,27,200000])
        self.assertEqual(list(transform([from_flow(f)])[0][-3:]),[34,.5,10])
        self.assertEqual(sum(r['ids']['counts'].values()),4)

    def test_explanation_additivity(self):
        r,_=analyze(sample())
        for flow in r['flows']:
            pred=flow['prediction']
            x=transform([from_flow(flow)])
            margins=classifier().predict(xgb.DMatrix(x,nthread=1),output_margin=True)[0]
            self.assertEqual(evaluation()['labels'][np.argmax(margins)],pred['label'])
            self.assertEqual(len(pred['shap']),len(FEATURES))
            self.assertAlmostEqual(pred['base_margin']+sum(t['effect'] for t in pred['shap']),
                                   float(max(margins)),places=3)
    def test_skips_other_protocols(self):
        r={'flows':[{'protocol':'ICMP'}]}
        predict(r)
        self.assertEqual(r['ids']['scored'],0)

    def test_metrics(self):
        data=evaluation()
        for m in data['results'].values():
            cm=np.array(m['matrix'])
            self.assertEqual(cm.sum(),data['counts']['test'])
            self.assertAlmostEqual(np.trace(cm)/cm.sum(),m['scores']['accuracy'])
        page=self.client.get('/models/')
        self.assertContains(page,'Confusion matrix',count=2)
        self.assertContains(page,'Random Forest')

    def test_display(self):
        page=self.client.post('/',{'capture':sample()},follow=True)
        self.assertContains(page,'TreeSHAP')
        self.assertContains(page,'Why?')
        self.assertContains(page,'Predicted traffic classes')
