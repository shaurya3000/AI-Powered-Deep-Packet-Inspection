"""Fit a local model from independently labelled JSON flow reports."""
import csv, json, sys, re
from pathlib import Path
from functools import lru_cache
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'backend'))
from analyzer.tunnels import MODEL, FEATURES, eligible, fingerprint

@lru_cache(maxsize=2)
def read_report(path):
    return {f['key']:f for f in json.loads(path.read_text(encoding='utf8'))['flows']}

def fit(manifest,output):
    splits={'train':[], 'test':[]}
    groups={}
    seen=set()
    with manifest.open(encoding='utf-8-sig',newline='') as stream:
        for row in csv.DictReader(stream):
            path=(manifest.parent/row['report']).resolve()
            key,label,split,group=[row[k].strip() for k in ('key','label','split','session')]
            if not group or split not in splits or not re.fullmatch('direct|vpn(/[a-z0-9_-]+)?',label):
                raise ValueError('Check session, split and label')
            for g in [('session',group),('file',path)]:
                if groups.setdefault(g,split)!=split:
                    raise ValueError('A session or report crosses the train/test split')
            if (path,key) in seen:
                raise ValueError('Duplicate flow')
            seen.add((path,key))
            flow=read_report(path)[key]
            if eligible(flow):
                splits[split].append((flow,label))
    def data(rows):
        return fingerprint([x for x,y in rows]),[y for x,y in rows]
    x,y=data(splits['train'])
    test,actual=data(splits['test'])
    if set(y)!=set(actual) or 'direct' not in y or len(set(y))<2:
        raise ValueError('Include direct and the same VPN classes in each split')
    scaler=StandardScaler().fit(x)
    model=LogisticRegression(class_weight='balanced',max_iter=1000).fit(scaler.transform(x),y)
    results=classification_report(actual,model.predict(scaler.transform(test)),zero_division=0,output_dict=True)
    output.write_text(json.dumps(dict(features=FEATURES,labels=model.classes_.tolist(),
        mean=scaler.mean_.tolist(),scale=scaler.scale_.tolist(),weights=model.coef_.tolist(),
        bias=model.intercept_.tolist(),evaluation=results),indent=2),encoding='utf8')
    return results

if __name__=='__main__':
    print(json.dumps(fit(Path(sys.argv[1]),MODEL),indent=2))
