"""Regenerate the bundled offline dashboard example after building the engine."""
import json
import random
import struct
import sys
from generate_sample import ROOT, dns, packet, tls

sys.path.insert(0, str(ROOT/'backend'))
from analyzer.analysis import analyze
from django.core.files.uploadedfile import SimpleUploadedFile

def generate():
    rng = random.Random(37)
    frames = []
    services = ['www.youtube.com','github.com','www.google.com','www.facebook.com','www.instagram.com']
    # Vary the number of new connections over a minute.
    rates = [4,5,4,7,8,6,5,7,10,13,11,12,16,11,9,10,6,5,7,6,9,8,11,10,
             14,17,14,15,12,8,9,7,5,6,5,9,11,9,12,8,6,7,10,14,11,9,7,8]
    client = '192.0.2.10'
    port = 41000
    for i, count in enumerate(rates):
        queries = int(count*.35) + rng.randint(0,3)
        for j in range(count+queries):
            port += 1
            host = rng.choices(services,[40,26,18,10,6])[0]
            at = int((i+rng.random()*.9)*1250000)
            if j<queries:
                server = '198.51.100.53'
                frames.append((at,packet(client,server,port,53,dns(host),17)))
                frames.append((at+25000,packet(server,client,53,port,b'\0'*12,17)))
            else:
                server = '203.0.113.'+str(10+services.index(host))
                frames.append((at,packet(client,server,port,443,tls(host))))
                seq = 1
                for k in range(1,rng.randint(4,16)):
                    payload = bytes(rng.randint(100,1380))
                    frames.append((at+35000*k,packet(server,client,443,port,payload,seq=seq)))
                    seq += len(payload)
    path = ROOT/'captures/overview.pcap'
    with path.open('wb') as out:
        out.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        for ts,frame in sorted(frames):
            out.write(struct.pack('<IIII',1700000000+ts//1000000,ts%1000000,len(frame),len(frame))+frame)
    report,_=analyze(SimpleUploadedFile(path.name,path.read_bytes()))
    (ROOT/'backend/analyzer/example.json').write_text(json.dumps(report,separators=(',',':')),encoding='utf8')
    print(report['ids'],report['applications'])

if __name__=='__main__':
    generate()
