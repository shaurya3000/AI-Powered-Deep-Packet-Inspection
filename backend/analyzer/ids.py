"""Local XGBoost classifier. Scores are advisory and never change export rules."""
import json
from collections import Counter
from functools import lru_cache
from pathlib import Path

import numpy as np
import xgboost as xgb
from .reliability import assess
from .features import FEATURES, from_flow, transform

MODELS = Path(__file__).resolve().parents[2]/'models'


@lru_cache(maxsize=1)
def evaluation():
    data=json.loads((MODELS/'evaluation.json').read_text(encoding='utf8'))
    if data['features']!=FEATURES:
        raise ValueError('Model schema mismatch')
    return data


@lru_cache(maxsize=1)
def classifier():
    booster=xgb.Booster()
    booster.load_model(MODELS/'ids.ubj')
    booster.set_param({'nthread':2})
    return booster


def predict(report):
    flows=[f for f in report['flows'] if not f.get('tunnel') and f['protocol'] in ('TCP','UDP')]
    report['ids']={'model':'XGBoost · CICIDS2017','counts':{},'scored':len(flows)}
    if not flows:
        return
    labels=evaluation()['labels']
    x=transform([from_flow(f) for f in flows])
    model=classifier()
    scores=model.inplace_predict(x)
    choices=scores.argmax(axis=1)
    counts=Counter()
    for i,flow in enumerate(flows):
        label=labels[choices[i]]
        counts[label]+=1
        flow['prediction']={'label':label,'score':round(float(scores[i,choices[i]]),5)}
    report['ids']['counts']=dict(counts)
    for flow in flows:
        p=flow['prediction']
        p['triage']=assess(flow,p['label'],p['score'])
    report['ids']['triage']=dict(Counter(f['prediction']['triage'] for f in flows))
    # Bound explanation work to the largest flows. Native TreeSHAP uses raw margins.
    top=sorted(range(len(flows)),key=lambda i:flows[i]['bytes'],reverse=True)[:25]
    contributions=model.predict(xgb.DMatrix(x[top],nthread=2),pred_contribs=True,strict_shape=True)
    for i,by_class in zip(top,contributions):
        terms=by_class[choices[i]]
        flows[i]['prediction']['shap']=[
            dict(feature=FEATURES[j],value=round(float(x[i,j]),4),effect=round(float(terms[j]),5))
            for j in np.argsort(-np.abs(terms[:-1]))]
        flows[i]['prediction']['base_margin']=round(float(terms[-1]),5)
