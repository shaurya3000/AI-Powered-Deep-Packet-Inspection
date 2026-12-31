"""Evaluate frozen model on independently collected, schema-compatible labeled CSV.
Input columns: exact FIELDS from analyzer.features and Label (Benign or Attack).
Optional separate calibration CSV; never fit calibration on evaluation CSV.
"""
import argparse, hashlib, json, sys
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, classification_report, brier_score_loss
from sklearn.isotonic import IsotonicRegression
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'backend'))
from analyzer.features import FIELDS, transform
from analyzer.ids import classifier, evaluation

def load(path):
    df=pd.read_csv(path); df.columns=df.columns.str.strip()
    raw=df[FIELDS].apply(pd.to_numeric,errors='raise').to_numpy()
    if not np.isfinite(raw).all() or (raw<0).any(): raise ValueError('Invalid numeric features')
    labels=df.Label.str.strip().str.lower().map({'benign':0,'attack':1})
    if labels.isna().any() or labels.nunique()!=2: raise ValueError('Both Benign and Attack labels required')
    x=transform(raw); y=labels.to_numpy(); p=1-classifier().inplace_predict(x)[:,evaluation()['labels'].index('Benign')]
    return x,y,p

def metrics(y,p):
    cm=confusion_matrix(y,p>=.5,labels=[0,1]); tn,fp,fn,tp=cm.ravel()
    return dict(matrix=cm.tolist(),false_positive_rate=float(fp/(fp+tn)),recall=float(tp/(tp+fn)),brier=float(brier_score_loss(y,p)),report=classification_report(y,p>=.5,output_dict=True,zero_division=0))

def main():
    a=argparse.ArgumentParser(description=__doc__); a.add_argument('test',type=Path);a.add_argument('--calibration',type=Path);a.add_argument('--output',type=Path,default=Path('external_evaluation.json'));args=a.parse_args()
    x,y,p=load(args.test); out={'test_sha256':hashlib.sha256(args.test.read_bytes()).hexdigest(),'rows':len(y),'raw':metrics(y,p),'note':'Independent provenance and absence of overlap with original training data must be established by operator.'}
    if args.calibration:
        xc,yc,pc=load(args.calibration)
        if set(map(tuple,xc)).intersection(map(tuple,x)): raise ValueError('Calibration/test feature overlap')
        model=IsotonicRegression(out_of_bounds='clip').fit(pc,yc)
        out['calibrated']=metrics(y,model.predict(p));out['calibration_sha256']=hashlib.sha256(args.calibration.read_bytes()).hexdigest()
    args.output.write_text(json.dumps(out,indent=2));print(json.dumps(out,indent=2))
if __name__=='__main__':main()
