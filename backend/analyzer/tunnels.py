"""Optional metadata model. Estimates never affect packet labels or exports."""
import json
import re
from pathlib import Path
import numpy as np
from .features import FEATURES, from_flow, transform

MODEL=Path(__file__).resolve().parents[2]/'models/tunnel-local.json'

def eligible(f):
    return f['protocol'] in ('UDP','TCP') and f['packets']>=5 and f['duration_seconds']>0

def fingerprint(flows):
    return np.log1p(transform([from_flow(f) for f in flows]).astype(float))

def estimate(flows,path):
    model=json.loads(path.read_text(encoding='utf8'))
    if model['features']!=FEATURES:
        raise ValueError('Wrong features')
    labels=model['labels']
    if (not isinstance(labels,list) or len(labels)<2 or 'direct' not in labels
            or len(set(labels))!=len(labels)
            or any(not re.fullmatch('direct|vpn(/[a-z0-9_-]+)?',k) for k in labels)):
        raise ValueError('Invalid traffic categories')
    rows=1 if len(labels)==2 else len(labels)
    width=len(FEATURES)
    def tensor(key,shape):
        value=np.asarray(model[key],dtype=float)
        if value.shape!=shape or not np.isfinite(value).all():
            raise ValueError('Invalid model parameter '+key)
        return value
    scale=tensor('scale',(width,))
    if (scale<=0).any():
        raise ValueError('Invalid feature scale')
    x=(fingerprint(flows)-tensor('mean',(width,)))/scale
    scores=x @ tensor('weights',(rows,width)).T + tensor('bias',(rows,))
    if not np.isfinite(scores).all():
        raise ValueError('Invalid weights')
    if scores.shape[1]==1:
        scores=np.column_stack([np.zeros(len(flows)),scores[:,0]])
    probs=np.exp(scores-scores.max(axis=1,keepdims=True))
    probs/=probs.sum(axis=1,keepdims=True)
    for f,row in zip(flows,probs):
        vpn=sum(float(v) for k,v in zip(model['labels'],row) if k.startswith('vpn'))
        label=model['labels'][int(row.argmax())]
        f['traffic_estimate']={'vpn_score':round(vpn,4),
            'category':label if row.max()>=0.8 else 'uncertain'}

def summarize(report):
    flows=report['flows']
    candidates=[f for f in flows if eligible(f)]
    status='No local traffic model'
    if MODEL.is_file() and candidates:
        try:
            estimate(candidates,MODEL)
            status='Experimental local model · uncalibrated'
        except (ValueError,KeyError,IndexError,TypeError,OSError,ArithmeticError,AttributeError):
            for f in candidates:
                f.pop('traffic_estimate',None)
            status='Local model unavailable'
    elif MODEL.is_file():
        status='Too few packets for the local model'
    matched=[f for f in flows if f.get('tunnel')]
    report['vpn']={'flows':len(matched),'packets':sum(f['packets'] for f in matched),
        'model':status,'estimated':sum(f.get('traffic_estimate',{}).get('vpn_score',0)>=.8 for f in candidates),
        'examples':[dict(**f['tunnel'],connection=f['key'],packets=f['packets'])
                    for f in sorted(matched,key=lambda f:-f['packets'])[:5]]}
