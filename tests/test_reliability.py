import sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from analyzer.reliability import assess
class TriageTests(unittest.TestCase):
    def test_short(self): self.assertEqual(assess({'packets':1,'duration_seconds':0},'DoS',.99),'Insufficient observation')
    def test_uncertain(self): self.assertEqual(assess({'packets':5,'duration_seconds':1},'DoS',.7),'Uncertain prediction')
    def test_agreement(self): self.assertEqual(assess({'packets':5,'duration_seconds':1,'anomaly':True},'DoS',.99),'Review: both models flagged')
    def test_benign_outlier(self): self.assertEqual(assess({'packets':5,'duration_seconds':1,'anomaly':True},'Benign',.99),'Unusual')
