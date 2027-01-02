"""Single-user, loopback-only capture. No background collection on startup."""
import hashlib
import ipaddress
import secrets
import socket
import struct
import sys
import threading
import time
from collections import Counter, deque
from contextlib import closing

from django.core.files.uploadedfile import SimpleUploadedFile
from django.http import JsonResponse, HttpResponse
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from .analysis import ROOT, analyze
from .identity import Identity

HEADER = struct.pack('<IHHIIII', 0xa1b2c3d4,2,4,0,0,65535,1)
MAX_BYTES = 8 * 1024 * 1024
MAX_FRAMES = 12000
WINDOW = 15
IDLE = 30
LIMIT = 900
DEMO = 'replay'


def devices():
    from scapy.all import conf
    if sys.platform == 'win32' and not conf.use_pcap:
        raise RuntimeError('Install Npcap and restart the dashboard.')
    conf.ifaces.reload()
    result = {}
    for dev in conf.ifaces.values():
        ips = set()
        for addr in dev.ips.get(4, []):
            ip = ipaddress.IPv4Address(addr)
            if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
                ips.add(str(ip))
        if ips and dev.mac and dev.mac != '00:00:00:00:00:00':
            key = hashlib.sha256((dev.network_name + str(sorted(ips))).encode()).hexdigest()[:24]
            result[key] = (dev, ips)
    return result


def native(session, device, ips):
    from scapy.all import conf, sniff, Ether
    # The server constructs the filter exclusively from locally enumerated IPs.
    rule = 'ip and (' + ' or '.join('host '+ip for ip in sorted(ips)) + ')'
    kwargs = dict(iface=device, promisc=False)
    if conf.use_pcap:
        kwargs['filter'] = rule
    while session.active():
        if session.state=='paused':
            session.halt.wait(.2)
            continue
        with closing(conf.L2listen(**kwargs)) as stream:
            def receive(pkt):
                if isinstance(pkt, Ether):
                    session.add(pkt.original, float(pkt.time), ips, getattr(pkt,'wirelen',None))
            while session.active() and session.state=='running':
                sniff(opened_socket=stream, store=False, timeout=0.4, prn=receive,
                      stop_filter=lambda _: session.halt.is_set())


def replay(session):
    records = []
    for name in ('applications.pcap','sample.pcap','vpn.pcap'):
        with (ROOT/'captures'/name).open('rb') as f:
            f.read(24)
            while header := f.read(16):
                records.append(f.read(struct.unpack('<IIII',header)[2]))
    ips = {'192.0.2.1','192.0.2.10','192.0.2.99'}
    while session.active():
        for frame in records:
            if session.halt.wait(.035) or not session.active():
                return
            session.add(frame,time.time(),ips)


class Session:
    def __init__(self, source, token):
        self.source, self.token = source, token
        self.lock = threading.RLock()
        self.halt = threading.Event()
        self.state = 'running'
        self.started = self.seen = time.monotonic()
        self.ended = None
        self.paused_at = None
        self.frames = deque()
        self.size = self.total = self.evicted = 0
        self.accounted = 0
        self.apps = Counter()
        self.protocols = Counter()
        self.peak = 0
        self.rates = deque()
        self.summary = {}
        self.identity = Identity()
        self.buffer_mib = 8
        self.warning = self.error = ''
        self.reader = None
        self.discard = threading.Event()

    def active(self):
        now = time.monotonic()
        if now-self.seen > IDLE or now-self.started > LIMIT:
            self.end('Session expired. Start a new capture.')
        return not self.halt.is_set()

    def end(self, message=''):
        with self.lock:
            self.halt.set()
            self.state = 'stopped'
            self.ended = self.ended or time.monotonic()
            self.rates.clear()
            if message:
                self.error = message

    def add(self, raw, stamp, ips, wire=None):
        if not raw or len(raw)<34 or raw[12:14]!=b'\x08\x00' or raw[14]>>4 != 4:
            return
        src,dst = socket.inet_ntoa(raw[26:30]), socket.inet_ntoa(raw[30:34])
        if src not in ips and dst not in ips:
            return
        n = len(raw)
        if n>65535:
            return
        sec = int(stamp)
        record = struct.pack('<IIII',sec,int((stamp-sec)*1e6),n,max(n,wire or n))+raw
        with self.lock:
            if self.state!='running':
                return
            now = time.monotonic()
            self.frames.append((now,record))
            self.size += len(record)
            self.total += 1
            while self.size > self.buffer_mib * 1024 * 1024 or len(self.frames)>MAX_FRAMES:
                self.size -= len(self.frames.popleft()[1])
                self.evicted += 1
            self.rates.append((now,n if src in ips else 0,n if dst in ips else 0))
            self.trim(now)

    def trim(self, now):
        while self.rates and self.rates[0][0]<now-1:
            self.rates.popleft()

    def snapshot(self, window=False):
        with self.lock:
            cutoff = (self.paused_at or self.ended or time.monotonic())-WINDOW
            return HEADER+b''.join(data for ts,data in self.frames if not window or ts>=cutoff)

    def status(self):
        with self.lock:
            self.seen=time.monotonic()
            self.trim(self.seen)
            up=sum(r[1] for r in self.rates)*8/1e6
            down=sum(r[2] for r in self.rates)*8/1e6
            self.peak=max(self.peak,up,down)
            pending=self.total-self.accounted
            apps, protocols = self.apps.copy(), self.protocols.copy()
            if pending:
                apps['Awaiting analysis']=protocols['Awaiting analysis']=pending
            return dict(session_apps=dict(apps),session_protocols=dict(protocols),
                        pending=pending,peak=self.peak,state=self.state,source=self.source,buffer_mib=self.buffer_mib,total=self.total,retained=len(self.frames),
                        evicted=self.evicted,pps=len(self.rates),error=self.error,warning=self.warning,
                        up=up,down=down,
                        summary=self.summary)

    def inspect_window(self):
        # The retained window is a contiguous suffix of the capture. Freeze its
        # end and the accounting cursor together, then release the capture lock.
        with self.lock:
            end = self.total
            cursor = self.accounted
            cutoff = (self.paused_at or self.ended or time.monotonic()) - WINDOW
            records = [raw for ts, raw in self.frames if ts >= cutoff]
        first = end - len(records)
        offset = max(0, cursor - first)
        fresh = len(records) - offset
        apps, protocols = Counter(), Counter()
        summary = {}
        if records:
            upload = SimpleUploadedFile('window.pcap', HEADER + b''.join(records))
            data, _ = analyze(upload, identity=self.identity, live_offset=offset)
            for flow in data['flows']:
                n = flow['fresh_packets']
                if not n:
                    continue
                label = flow['identity']['label']
                if label in ('TCP','UDP'):
                    label = 'Unidentified'
                apps[label] += n
                protocols[flow['protocol']] += n
            skipped = fresh - sum(protocols.values())
            if skipped < 0:
                raise ValueError('Invalid packet count')
            if skipped:
                apps['Unparsed'] = protocols['Unparsed'] = skipped
            summary = {k:data[k] for k in ('flow_count','applications','protocols',
                       'anomaly_count','ml_status','parsed_packets','ids','evidence','vpn')}
        if first > cursor:
            apps['Missed before analysis'] = protocols['Missed before analysis'] = first-cursor
        with self.lock:
            if self.discard.is_set() or self.accounted != cursor:
                return
            self.apps.update(apps)
            self.protocols.update(protocols)
            self.accounted = end
            self.summary, self.warning = summary, ''

    def inspect(self):
        previous = -1
        while True:
            with self.lock:
                count, stopped = self.total, self.halt.is_set()
                active = self.state == 'running'
            if count != previous or stopped or active:
                try:
                    self.inspect_window()
                    previous = count
                except Exception:
                    with self.lock:
                        self.warning = 'Window analysis failed. Check Java and Python dependencies.'
                        if stopped:
                            missing = self.total - self.accounted
                            if missing:
                                self.apps['Analysis failed'] += missing
                                self.protocols['Analysis failed'] += missing
                            self.accounted = self.total
            if stopped:
                break
            self.halt.wait(2)
        # Forget raw frames and results automatically after the export grace period.
        self.discard.wait(300)
        with self.lock:
            self.frames.clear()
            self.summary = {}
            self.identity = Identity()
            self.error = 'Raw capture expired. Session totals are still available.'

    def capture(self, adapter):
        try:
            if self.source==DEMO:
                replay(self)
            else:
                native(self,*adapter)
        except Exception:
            self.end('Cannot open or read this adapter. Check driver, capture permissions and connection.')
        finally:
            self.end()

    def launch(self, adapter=None):
        self.halt.clear()
        self.state='running'
        self.reader = threading.Thread(target=self.capture,args=(adapter,),daemon=True)
        self.reader.start()
        threading.Thread(target=self.inspect,daemon=True).start()


current = None
guard = threading.Lock()


@require_POST
@never_cache
def control(request):
    global current
    if request.META.get('REMOTE_ADDR') not in ('127.0.0.1','::1'):
        return JsonResponse({'error':'Local access only.'},status=403)
    action = request.POST.get('action')
    token = request.POST.get('token','')
    if not (32<=len(token)<=128 and token.isascii()):
        return JsonResponse({'error':'Invalid session.'},status=403)
    with guard:
        if action=='devices':
            try:
                found=devices()
                return JsonResponse({'devices':{key:f"{d.name} · {', '.join(sorted(ips))}"
                                                for key,(d,ips) in found.items()}})
            except Exception:
                return JsonResponse({'devices':{},'note':'Adapter discovery unavailable. Check Npcap or capture permissions.'})
        if action=='start':
            if current and current.state!='stopped':
                return JsonResponse({'error':'Stop the active session first.'},status=409)
            capacity=request.POST.get('buffer_mib','8')
            if capacity not in ('4','8','16','24'):
                return JsonResponse({'error':'Invalid buffer size.'},status=400)
            source=request.POST.get('source')
            adapter=None
            if source!=DEMO:
                try:
                    adapter=devices().get(source)
                except Exception:
                    adapter=None
                if not adapter or request.POST.get('authorized')!='yes':
                    return JsonResponse({'error':'Select an available authorized local adapter.'},status=400)
            if current:
                current.discard.set()
            current=Session(source,token)
            current.buffer_mib=int(capacity)
            current.launch(adapter)
        s=current
        if not s or not secrets.compare_digest(s.token,token):
            return JsonResponse({'state':'idle'})
        if action=='export':
            if not s.frames:
                return JsonResponse({'error':'No buffered packets.'},status=400)
            response=HttpResponse(s.snapshot(),content_type='application/vnd.tcpdump.pcap')
            response['Content-Disposition']='attachment; filename="capture.pcap"'
            return response
        if action=='clear':
            s.end()
            with s.lock:
                s.frames.clear()
                s.summary={}
            s.discard.set()
            current=None
            return JsonResponse({'state':'idle'})
        if action=='stop':
            s.end()
        elif action in ('pause','resume'):
            with s.lock:
                if s.state!='stopped':
                    if action=='pause' and s.state!='paused':
                        s.paused_at=time.monotonic()
                    elif action=='resume':
                        s.paused_at=None
                    s.state='paused' if action=='pause' else 'running'
                    s.rates.clear()
        return JsonResponse(s.status())
