"""Passive attribution with session-local, bounded metadata. No DNS lookups."""
import socket
import struct
from collections import Counter, OrderedDict

import dns.exception
import dns.flags
import dns.message
import dns.rdatatype


def datagrams(path):
    with path.open('rb') as stream:
        magic=stream.read(24)[:4]
        order='<' if magic in (b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1') else '>'
        scale=1e9 if magic in (b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d') else 1e6
        while header:=stream.read(16):
            sec,frac,n,_=struct.unpack(order+'IIII',header)
            raw=stream.read(n)
            start=14
            for _ in range(2):
                if raw[start-2:start] in (b'\x81\x00',b'\x88\xa8'):
                    start+=4
            if raw[start-2:start]!=b'\x08\x00' or len(raw)<start+20:
                continue
            if raw[start]>>4!=4 or raw[start+9]!=17 or int.from_bytes(raw[start+6:start+8],'big')&0x3fff:
                continue
            pos=start+4*(raw[start]&15)
            if pos<start+20 or pos+8>len(raw):
                continue
            sp,dp,size=struct.unpack_from('!HHH',raw,pos)
            if 53 not in (sp,dp) or not 20<=size<=4104 or pos+size>min(len(raw),start+int.from_bytes(raw[start+2:start+4],'big')):
                continue
            src,dst=(socket.inet_ntoa(raw[i:i+4]) for i in (start+12,start+16))
            yield sec+frac/scale,src,dst,sp,dp,raw[pos+8:pos+size]


class Identity:
    def __init__(self):
        self.direct=OrderedDict()
        self.answers=OrderedDict()

    def learn(self,path,catalog):
        queries={}
        for index,(ts,src,dst,sp,dp,wire) in enumerate(datagrams(path)):
            if index>=4096:
                break
            try:
                msg=dns.message.from_wire(wire)
            except (dns.exception.DNSException,ValueError,IndexError,struct.error):
                continue
            if msg.flags & dns.flags.TC or msg.rcode() or msg.opcode() or len(msg.question)!=1:
                continue
            q=msg.question[0]
            if q.rdtype!=dns.rdatatype.A or q.rdclass!=1:
                continue
            host=q.name.to_text(omit_final_dot=True).lower()
            if dp==53 and not msg.flags & dns.flags.QR:
                queries[(src,dst,sp,msg.id,host)]=ts
                continue
            when=queries.pop((dst,src,dp,msg.id,host),None)
            if sp!=53 or when is None or not 0<=ts-when<=10 or not msg.flags & dns.flags.QR:
                continue
            owner=q.name
            ttl=120
            for _ in range(8):
                alias=next((a for a in msg.answer if a.name==owner and a.rdtype==dns.rdatatype.CNAME and a.rdclass==1),None)
                if not alias:
                    break
                owner=alias[0].target
                ttl=min(ttl,alias.ttl)
            for rr in msg.answer:
                if rr.name!=owner or rr.rdtype!=dns.rdatatype.A or rr.rdclass!=1:
                    continue
                for record in rr:
                    key=(dst,record.address)
                    entries=self.answers.setdefault(key,{})
                    self.answers.move_to_end(key)
                    entries[host]=(ts,ts+min(ttl,rr.ttl),catalog.get(host,''))
                    if len(entries)>16:
                        entries.clear()
                        entries['*']=(ts,ts+120,'')
                    if len(self.answers)>4096:
                        self.answers.popitem(last=False)

    def apply(self,report,path):
        if report['protocols'].get('UDP'):
            self.learn(path,report.pop('dns_catalog',{}))
        else:
            report.pop('dns_catalog',None)
        totals=Counter()
        evidence=Counter()
        for f in report['flows']:
            key=f['key']
            start,end=f['first_seen'],f['last_seen']
            label=' + '.join(f['services']) or f['application']
            basis='Port hint' if '(port)' in label else 'Protocol'
            host=', '.join(f['domains'][:2])
            if f['syn'] or f['closed'] or host:
                self.direct.pop(key,None)
            saved=self.direct.get(key)
            if f.get('tunnel'):
                self.direct.pop(key,None)
                basis=f['tunnel']['reason']
            elif host:
                basis='DNS query' if f['application'].startswith('DNS') else f['application']
                if f['reassembled']:
                    basis+=' · reassembled'
                if f['services'] and not f['closed']:
                    self.direct[key]=(end,label,host)
                    self.direct.move_to_end(key)
                    if len(self.direct)>8192:
                        self.direct.popitem(last=False)
            elif saved and 0<=end-saved[0]<=90:
                label,host=saved[1:]
                basis='Earlier hostname · same flow'
                self.direct[key]=(end,label,host)
                self.direct.move_to_end(key)
            elif (f['destination_port'] in (80,443) or f['source_port'] in (80,443)) and not f['application'].startswith('DNS'):
                client,server=f['source'],f['destination']
                if f['source_port'] in (80,443):
                    client,server=server,client
                entries=self.answers.get((client,server),{})
                matches=[(h,s) for h,(at,expiry,s) in entries.items() if at<=start<expiry]
                if len(matches)==1 and matches[0][1]:
                    host,service=matches[0]
                    label=service+' (DNS estimate)'
                    basis='DNS estimate · '+f['application']
                elif len(matches)>1:
                    basis='Shared IP · ambiguous'
                elif label.startswith('QUIC v'):
                    basis='QUIC Initial header'
            f['identity']={'label':label,'basis':basis,'hostname':host}
            totals[label]+=f['packets']
            evidence[(label,basis)]+=f['packets']
        report['applications']=dict(totals)
        report['evidence']=[dict(label=k[0],basis=k[1],packets=n) for k,n in evidence.most_common(24)]
