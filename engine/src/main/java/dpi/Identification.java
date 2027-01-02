package dpi;

import static dpi.Main.*;
import java.io.ByteArrayOutputStream;
import java.util.*;
import java.nio.ByteBuffer;

/** Bounded TCP request prefix reconstruction and visible QUIC header checks. */
final class Identification {
    record Piece(int seq, byte[] bytes, int start, int length) {}
    static final int LIMIT=32768;
    static void enrich(Capture cap, Packet[] packets, Map<String,Flow> flows) {
        Map<String,List<Piece>> prefixes=new HashMap<>();
        for (int i=0;i<packets.length;i++) {
            Packet p=packets[i];
            if(p==null) continue;
            Flow f=flows.get(p.key());
            Tunnels.observe(f,p,cap.frames().get(i).data());
            if(p.syn()) f.syn=true;
            if(p.closed()) f.closed=true;
            if(p.protocol().equals("UDP") && p.payload()>0 && (p.sport()==443 || p.dport()==443)) {
                String version=initial(cap.frames().get(i).data(),p.offset(),p.payload());
                if(!version.isEmpty() && f.domains.isEmpty()) {
                    f.application=version;
                    String host=Quic.hostname(cap.frames().get(i).data(),p.offset(),p.payload());
                    if(!host.isEmpty()) {
                        f.domains.add(host);
                        String service=Applications.identify(host);
                        if(!service.isEmpty()) f.services.add(service);
                        f.application=version+" · TLS SNI";
                    }
                }
            }
            if(!p.protocol().equals("TCP") || p.payload()==0 || !f.domains.isEmpty()
                    || p.sport()==53 || p.dport()==53) continue;
            String direction=p.key()+" "+p.source()+":"+p.sport();
            List<Piece> pieces=prefixes.computeIfAbsent(direction,k->new ArrayList<>());
            if(pieces.size()<48) pieces.add(new Piece(p.seq(),cap.frames().get(i).data(),p.offset(),p.payload()));
        }
        for(var entry:prefixes.entrySet()){
            List<Piece> pieces=entry.getValue();
            if(pieces.size()==1 && u8(pieces.get(0).bytes(),pieces.get(0).start())!=22) continue;
            String key=entry.getKey();
            Flow f=flows.get(key.substring(0,key.lastIndexOf(' ')));
            if(!f.domains.isEmpty()) continue;
            int base=pieces.get(0).seq();
            pieces.sort(Comparator.comparingInt(piece->piece.seq()-base));
            Piece start=pieces.get(0);
            int b=u8(start.bytes(),start.start());
            if(b!=22 && (b<'A'||b>'Z')) continue;
            byte[] buf=new byte[Math.min(LIMIT,pieces.stream().mapToInt(Piece::length).sum())];
            int used=0;
            for(Piece piece:pieces){
                int at=piece.seq()-start.seq();
                if(at<0 || at>used || at>=buf.length) break;
                int size=Math.min(piece.length(),buf.length-at);
                int overlap=Math.min(used-at,size);
                if(!Arrays.equals(buf,at,at+overlap,piece.bytes(),piece.start(),piece.start()+overlap)){
                    used=0; break;
                }
                System.arraycopy(piece.bytes(),piece.start(),buf,at,size);
                used=Math.max(used,at+size);
                if(used==buf.length) break;
            }
            if(used==0) continue;
            String host=b==22?hello(buf,used):Applications.httpHost(buf,0,used);
            if(host.isEmpty()) continue;
            f.domains.add(host);
            String name=Applications.identify(host);
            if(!name.isEmpty()) f.services.add(name);
            f.application=b==22?"TLS (SNI)":"HTTP (Host)";
            f.reassembled=true;
        }
    }

    static String hello(byte[] bytes,int end){
        // Join consecutive plaintext handshake records only, up to one ClientHello.
        ByteArrayOutputStream body=new ByteArrayOutputStream();
        body.writeBytes(new byte[]{22,3,3,0,0});
        int p=0, required=-1;
        while(p+5<=end && u8(bytes,p)==22 && u8(bytes,p+1)==3){
            int n=u16(bytes,p+3);
            if(n==0 || n>16384 || p+5+n>end) return "";
            body.write(bytes,p+5,n);
            p+=5+n;
            if(required<0 && body.size()>=9) required=9+u24(body.toByteArray(),6);
            if(required>=0 && body.size()>=required){
                byte[] record=body.toByteArray();
                record[3]=(byte)((record.length-5)>>>8);
                record[4]=(byte)(record.length-5);
                return tls(record,0,record.length);
            }
        }
        return "";
    }

    // Validate public long-header structure only. No keys or encrypted payload processing.
    static String initial(byte[] a,int p,int size){
        if(size<1200 || (u8(a,p)&0xc0)!=0xc0) return "";
        int end=p+size, type=(u8(a,p)>>4)&3;
        int version=ByteBuffer.wrap(a,p+1,4).getInt();
        if(!((version==1 && type==0)||(version==0x6b3343cf && type==1))) return "";
        p+=5;
        for(int i=0;i<2;i++){
            int len=u8(a,p++);
            if(len>20 || p+len>=end) return "";
            p+=len;
        }
        for(int i=0;i<2;i++){
            if(p>=end) return "";
            int n=1<<(u8(a,p)>>6);
            if(p+n>end) return "";
            long value=u8(a,p++)&63;
            while(--n>0) value=(value<<8)|u8(a,p++);
            if(value>end-p || (i==1 && value<17)) return "";
            p+=(int)value;
        }
        return version==1?"QUIC v1 (Initial)":"QUIC v2 (Initial)";
    }
}
