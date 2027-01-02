"""Run the local Java engine and optionally score flow-level anomalies."""
import ipaddress
import json
import re
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
JAR = ROOT / 'engine' / 'target' / 'dpi-engine.jar'
MAX_UPLOAD = 32 * 1024 * 1024


def validate_filters(ip='', domain='', protocol=''):
    ip, domain, protocol = ip.strip(), domain.strip().lower().rstrip('.'), protocol.strip().upper()
    if ip:
        ip = str(ipaddress.IPv4Address(ip))
    if domain and (len(domain)>253 or not re.fullmatch(r'[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?',domain) or '..' in domain):
        raise ValueError('Enter a valid domain.')
    if protocol not in ('', 'TCP', 'UDP', 'ICMP'):
        raise ValueError('Choose TCP, UDP or ICMP.')
    return ip, domain, protocol


def score_flows(report):
    flows = report['flows']
    if len(flows) < 20:
        report['ml_status'] = 'Not scored: at least 20 flows are required.'
        report['anomaly_count'] = None
        return report
    from sklearn.ensemble import IsolationForest
    from math import log1p
    features = [[log1p(f['packets']), log1p(f['bytes']), log1p(f['bytes']/max(f['packets'],1)),
                 log1p(f['duration_seconds'])] for f in flows]
    model = IsolationForest(n_estimators=100, contamination='auto', random_state=42, n_jobs=1)
    labels = model.fit_predict(features)
    scores = model.decision_function(features)
    for flow, label, score in zip(flows, labels, scores):
        flow['anomaly'] = bool(label == -1)
        flow['anomaly_score'] = round(float(-score), 5)
    report['anomaly_count'] = sum(f['anomaly'] for f in flows)
    report['ml_status'] = 'Exploratory Isolation Forest fitted on this capture; outliers are not confirmed attacks.'
    return report


def analyze(upload, ip='', domain='', protocol='', export=False, options=None, identity=None, live_offset=None):
    ip, domain, protocol = validate_filters(ip, domain, protocol)
    if not JAR.is_file():
        raise RuntimeError('Java engine missing. Run python scripts/build_engine.py from the repository root.')
    with tempfile.TemporaryDirectory(prefix='dpi-') as tmp:
        path = Path(tmp)/'input.pcap'
        size=0
        with path.open('wb') as f:
            for chunk in upload.chunks():
                size += len(chunk)
                if size > MAX_UPLOAD:
                    raise ValueError('Capture exceeds 32 MiB.')
                f.write(chunk)
        cmd = ['java', '-Dfile.encoding=UTF-8', '-Xmx512m', '-jar', str(JAR), str(path)]
        if live_offset is not None:
            cmd.extend(["--live-offset", str(live_offset)])
        for key,value in [('--ip',ip),('--domain',domain),('--protocol',protocol)]:
            if value: cmd.extend([key,value])
        options = options or {}
        for name in ('block_app', 'block_ip', 'block_domain', 'app', 'lbs', 'fps'):
            raw = options.get(name, '').strip()
            if not raw:
                continue
            values = raw.split(',') if name.startswith('block_') else [raw]
            if len(values) > 32 or len(raw) > 1024:
                raise ValueError('Use up to 32 rules per field and 1024 characters.')
            for value in values:
                value = value.strip()
                if not value:
                    raise ValueError('Empty filter rule.')
                cmd.extend(['--' + name.replace('_', '-'), value])
        output = Path(tmp)/'filtered.pcap'
        if export: cmd.extend(['--export',str(output)])
        try:
            result = subprocess.run(cmd,capture_output=True,text=True,encoding='utf-8',timeout=60,check=False)
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError('Capture analysis timed out.') from exc
        except FileNotFoundError as exc:
            raise RuntimeError('Java not found. Install JDK 17 or newer.') from exc
        if result.returncode:
            raise ValueError(result.stderr.strip()[:350] or 'Invalid or unsupported capture.')
        from .ids import predict
        report = score_flows(json.loads(result.stdout))
        from .identity import Identity
        (identity or Identity()).apply(report,path)
        from .tunnels import summarize
        summarize(report)
        predict(report)
        return report, output.read_bytes() if export else None
