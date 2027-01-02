package dpi;

import static dpi.Main.*;
import java.nio.ByteBuffer;

/** Passive outer-header hints. No keys, payload decryption or inner traffic inspection. */
final class Tunnels {
    // Only compare counters from the same sender and session.
    private static final class Sequence {
        long key=-1, last;
        int seen;
        boolean repeated(long id,long value,boolean esp) {
            if(id!=key) {
                key=id;
                last=value;
                seen=1;
            } else if(Long.compareUnsigned(value,last)>0) {
                seen=esp && value-last>=4096 ? 1 : seen+1;
                last=value;
            }
            return seen>=3;
        }
    }

    static final class Evidence {
        String protocol="", reason="", peer="";
        int strength;
        private final Sequence[] counters=new Sequence[4];
        Sequence counter(int index) {
            if(counters[index]==null) counters[index]=new Sequence();
            return counters[index];
        }
        void mark(int rank,String name,String why,String endpoint) {
            if(rank>strength) {
                protocol=name; reason=why; peer=endpoint; strength=rank;
            }
        }
    }

    private static long word(byte[] a,int at) {
        return Integer.toUnsignedLong(ByteBuffer.wrap(a,at,4).getInt());
    }

    static void observe(Flow f,Packet p,byte[] a) {
        boolean udp=p.protocol().equals("UDP"), esp=p.protocol().equals("IP-50");
        int off=p.offset(), n=p.payload();
        if(n<4 || !(udp || esp || p.protocol().equals("TCP"))) return;
        // A snaplen cut must not turn a longer datagram into a fixed-size handshake.
        if(udp && u16(a,off-4)!=n+8) return;
        int direction=p.source().equals(f.source) && p.sport()==f.sport ? 0 : 1;
        boolean nat=p.sport()==4500 || p.dport()==4500;
        boolean ike=nat || p.sport()==500 || p.dport()==500;
        long first=word(a,off);
        int b=u8(a,off);
        boolean wg=udp && b>=1 && b<=4 && first==((long)b<<24);
        boolean tcp=!udp && !esp;
        int start=off+(tcp?2:0), len=n-(tcp?2:0);
        int opcode=u8(a,start);
        boolean reset=(opcode==56 || opcode==64 || opcode==80) && len>=14 &&
            (!tcp || u16(a,off)==len);
        if(!esp && !wg && !(udp && ike) && !reset) return;
        if(f.tunnel==null) f.tunnel=new Evidence();
        Evidence e=f.tunnel;
        if(wg) {
            if((b==1 && n==148 || b==2 && n==92) && word(a,off+4)!=0)
                e.mark(3,"WireGuard","Handshake type, reserved bytes and message length",b==1?p.dest():p.source());
            if(b==4 && n>=32 && word(a,off+4)!=0) {
                long key=word(a,off+4);
                long count=ByteBuffer.wrap(a,off+8,8).order(java.nio.ByteOrder.LITTLE_ENDIAN).getLong();
                if(e.counter(direction).repeated(key,count,false))
                    e.mark(2,"WireGuard","Repeated transport headers with increasing counters","");
            }
        }
        if(udp && ike && (!nat || first==0)) {
            int h=off+(nat?4:0), size=n-(h-off);
            if(size>=32 && (word(a,h)!=0 || word(a,h+4)!=0) && u8(a,h+17)==32
                && u8(a,h+18)>=34 && u8(a,h+18)<=37 && word(a,h+24)==size
                && u8(a,h+16)!=0 && u16(a,h+30)>=4 && u16(a,h+30)<=size-28) {
                e.mark(3,"IPsec / IKEv2","IKEv2 version, exchange type and declared length",
                    u8(a,h+18)==34?((u8(a,h+19)&32)==0?p.dest():p.source()):"");
            }
        }
        if((esp || udp && nat) && n>=16 && first>=256) {
            long seq=word(a,off+4);
            if(esp) e.mark(2,"IPsec ESP","IPv4 protocol 50 and ESP header","");
            else if(e.counter(2+direction).repeated(first,seq,true))
                e.mark(1,"Possible IPsec NAT-T","UDP 4500 with stable SPI and increasing sequence numbers","");
        }
        if(reset && (word(a,start+1)!=0 || word(a,start+5)!=0)) {
            // Plain control reset, with optional ACK identifiers and remote session ID.
            int ack=u8(a,start+9), id=start+10+4*ack+(ack==0?0:8);
            if(ack<=8 && id+4<=start+len && word(a,id)==0 && (opcode==80 || id+4==start+len))
                e.mark(2,"OpenVPN","Control reset opcode, session ID and packet framing",opcode==64?p.source():p.dest());
        }
    }
}
