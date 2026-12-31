"""Train on labeled CICIDS2017 flow CSVs in a ZIP. No packet contents required."""
import sys, zipfile, hashlib, json, platform
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'backend'))
import numpy as np
import pandas as pd
import sklearn
import xgboost as xgb
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from analyzer.features import FIELDS, FEATURES, transform

LABELS = ['Benign','Bot','Brute force','DDoS','DoS','Port scan']
MAPPING = {'BENIGN':0,'Bot':1,'FTP-Patator':2,'SSH-Patator':2,
           'DDoS':3,'DoS GoldenEye':4,'DoS Hulk':4,'DoS Slowhttptest':4,
           'DoS slowloris':4,'PortScan':5}

def sample(path):
    rng = np.random.default_rng(42)
    pieces = []
    counts = {}
    with zipfile.ZipFile(path) as z:
        for name in sorted(z.namelist()):
            if not name.lower().endswith('.csv'):
                continue
            with z.open(name) as stream:
                for df in pd.read_csv(stream,encoding='latin1',chunksize=100000,
                                      usecols=lambda c:c.strip() in FIELDS+['Label']):
                    df.columns = df.columns.str.strip()
                    y = df.Label.str.strip().map(MAPPING)
                    raw = df[FIELDS].apply(pd.to_numeric,errors='coerce')
                    ok = y.notna() & np.isfinite(raw).all(axis=1) & (raw>=0).all(axis=1)
                    counts['read'] = counts.get('read',0)+len(df)
                    counts['eligible'] = counts.get('eligible',0)+int(ok.sum())
                    part = raw[ok].copy()
                    part['target'] = y[ok].astype(int)
                    part['priority'] = rng.random(len(part))
                    # Fixed random priorities give a uniform capped sample per label.
                    pieces.append(part)
            print('Loaded',name,flush=True)
    data=pd.concat(pieces,ignore_index=True)
    data=pd.concat([g.nsmallest(50000 if c==0 else 12000,'priority')
                    for c,g in data.groupby('target')],ignore_index=True)
    X=transform(data[FIELDS].to_numpy())
    y=data.target.to_numpy()
    # Hash only input features. Identical model inputs always stay on one side.
    groups=pd.util.hash_pandas_object(pd.DataFrame(X),index=False).to_numpy()
    test=groups%5==0
    assert not set(groups[test]).intersection(groups[~test])
    assert len(np.unique(y[test]))==len(np.unique(y[~test]))==len(LABELS)
    counts.update(train=int((~test).sum()),test=int(test.sum()),unique_inputs=int(len(set(groups))))
    return X[~test],y[~test],X[test],y[test],counts

def evaluate(y,pred):
    scores=classification_report(y,pred,target_names=LABELS,output_dict=True,zero_division=0)
    return dict(scores=scores,matrix=confusion_matrix(y,pred).tolist())

def main(path):
    out=ROOT/'models'
    out.mkdir(exist_ok=True)
    x,y,xt,yt,counts=sample(path)
    print(counts,flush=True)
    results={}
    models={'Random Forest': RandomForestClassifier(n_estimators=100,max_depth=16,
            min_samples_leaf=2,n_jobs=2,random_state=42),
            'XGBoost':xgb.XGBClassifier(n_estimators=85,max_depth=6,learning_rate=.16,
            tree_method='hist',n_jobs=2,random_state=42,eval_metric='mlogloss')}
    for name,model in models.items():
        model.fit(x,y)
        results[name]=evaluate(yt,model.predict(xt))
        print(name, results[name]['scores']['macro avg'],flush=True)
    # XGBoost was preselected for portable native inference and TreeSHAP support.
    model=models['XGBoost']
    model.get_booster().save_model(out/'ids.ubj')
    with open(path,'rb') as f:
        sha=hashlib.file_digest(f,'sha256').hexdigest()
    report=dict(dataset='CICIDS2017',source='https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset',
                sha256=sha,counts=counts,features=FEATURES,labels=LABELS,results=results,
                versions=dict(python=platform.python_version(),xgboost=xgb.__version__,
                              sklearn=sklearn.__version__,pandas=pd.__version__,numpy=np.__version__))
    (out/'evaluation.json').write_text(json.dumps(report,indent=2),encoding='utf8')
if __name__=='__main__':
    main(sys.argv[1])
