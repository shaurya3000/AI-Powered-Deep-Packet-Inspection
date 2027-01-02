package dpi;

import java.io.*;
import java.nio.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;

/** Offline classic-PCAP inspection. Never captures live traffic or decrypts TLS. */
public class Main {
    static final int MAX_FILE = 32 * 1024 * 1024, MAX_PACKETS = 100_000;
    record Frame(byte[] header, byte[] data, double time, long wireLength) {}
    record Packet(String source, String dest, int sport, int dport, String protocol,
                  String application, String domain, double time, int bytes, long wireBytes, int payload, int offset, int seq, boolean syn, boolean closed) {
        String key() {
            String a = source + ":" + sport, b = dest + ":" + dport;
            return protocol + " " + (a.compareTo(b) <= 0 ? a + " <-> " + b : b + " <-> " + a);
        }
    }
    record Capture(byte[] header, List<Frame> frames) {}
    static class Flow {
        int freshPackets;
        final String key, protocol, source, dest;
        final int sport, dport;
        String application;
        Tunnels.Evidence tunnel;
        Set<String> services = new TreeSet<>();
        boolean blocked, syn, closed, reassembled;
        Set<String> domains = new TreeSet<>();
        long packets, bytes, wireBytes;
        double first, last, previous;
        long maxGapUs;
        // Forward and reverse counts, payload totals, then maximum payloads.
        final long[] directional = new long[6];
        Flow(Packet p) {
            key=p.key(); protocol=p.protocol(); source=p.source(); dest=p.dest();
            sport=p.sport(); dport=p.dport(); application=p.application(); first=last=p.time();
        }
        void add(Packet p) {
            int direction = p.source().equals(source) && p.sport()==sport ? 0 : 1;
            directional[direction]++;
            directional[direction+2] += p.payload();
            directional[direction+4] = Math.max(directional[direction+4],p.payload());
            if (packets>0) maxGapUs=Math.max(maxGapUs,Math.round((p.time()-previous)*1e6));
            previous=p.time();
            packets++; bytes+=p.bytes(); wireBytes+=p.wireBytes(); first=Math.min(first,p.time()); last=Math.max(last,p.time());
            if (!p.domain().isEmpty()) {
                domains.add(p.domain());
                if (p.protocol().equals("TCP") && !p.application().startsWith("DNS")) {
                    String service=Applications.identify(p.domain());
                    if (!service.isEmpty()) services.add(service);
                }
            }
            if (!p.domain().isEmpty() || (domains.isEmpty() && !p.application().equals(p.protocol()))) application=p.application();
        }
    }
    static long unsigned(int n) { return Integer.toUnsignedLong(n); }
    static int u8(byte[] a,int i) { return a[i]&255; }
    static int u16(byte[] a,int i) { return (u8(a,i)<<8)|u8(a,i+1); }
    static int u24(byte[] a,int i) { return (u8(a,i)<<16)|u16(a,i+1); }
    static String ip(byte[] a,int i) { return u8(a,i)+"."+u8(a,i+1)+"."+u8(a,i+2)+"."+u8(a,i+3); }
    static byte[] exact(InputStream in,int n) throws IOException {
        byte[] b=in.readNBytes(n); if (b.length!=n) throw new IOException("Truncated PCAP record"); return b;
    }
    static Capture read(Path path) throws IOException {
        if (Files.size(path)>MAX_FILE) throw new IOException("PCAP exceeds 32 MiB limit");
        try(InputStream in=new BufferedInputStream(Files.newInputStream(path))) {
            byte[] header=exact(in,24);
            int magic=ByteBuffer.wrap(header).getInt();
            boolean little=magic==0xd4c3b2a1 || magic==0x4d3cb2a1;
            boolean nano=magic==0xa1b23c4d || magic==0x4d3cb2a1;
            if (!(little || magic==0xa1b2c3d4 || magic==0xa1b23c4d)) throw new IOException("Only classic PCAP is supported (not PCAPNG)");
            ByteOrder order=little?ByteOrder.LITTLE_ENDIAN:ByteOrder.BIG_ENDIAN;
            ByteBuffer h=ByteBuffer.wrap(header).order(order);
            if (Short.toUnsignedInt(h.getShort(4))!=2 || Short.toUnsignedInt(h.getShort(6))!=4) throw new IOException("Unsupported PCAP version");
            if ((h.getInt(20)&0xffff)!=1) throw new IOException("Only Ethernet link type is supported");
            long snap=unsigned(h.getInt(16)); if(snap==0) throw new IOException("Invalid snap length");
            List<Frame> frames=new ArrayList<>(); long total=24;
            while(true) {
                int first=in.read(); if(first==-1) break;
                if(frames.size()>=MAX_PACKETS) throw new IOException("Packet limit exceeded");
                byte[] rh=new byte[16]; rh[0]=(byte)first; System.arraycopy(exact(in,15),0,rh,1,15);
                ByteBuffer r=ByteBuffer.wrap(rh).order(order);
                long sec=unsigned(r.getInt()), frac=unsigned(r.getInt()), len=unsigned(r.getInt()), orig=unsigned(r.getInt());
                if(len>snap || len>orig || len>MAX_FILE || frac>=(nano?1_000_000_000L:1_000_000L) || (total+=16+len)>MAX_FILE) throw new IOException("Invalid PCAP record length or timestamp");
                frames.add(new Frame(rh,exact(in,(int)len),sec+frac/(nano?1e9:1e6),orig));
            }
            return new Capture(header,frames);
        }
    }
    static String cleanDomain(String s) {
        s=s.toLowerCase(Locale.ROOT); if(s.endsWith(".")) s=s.substring(0,s.length()-1);
        return s.length()<=253 && s.matches("[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9_])?") && !s.contains("..") ? s : "";
    }
    static String dns(byte[] a,int p,int end) {
        if(p+12>end || (u8(a,p+2)&128)!=0 || u16(a,p+4)==0) return "";
        p+=12; StringBuilder name=new StringBuilder();
        while(p<end) {
            int len=u8(a,p++); if(len==0) return p+4<=end?cleanDomain(name.toString()):"";
            if(len>63 || p+len>end || name.length()+len+1>253) return "";
            if(name.length()>0) name.append('.'); name.append(new String(a,p,len,StandardCharsets.US_ASCII)); p+=len;
        }
        return "";
    }
    // Parse a complete, plaintext TLS ClientHello record only; no decryption or stream reassembly.
    static String tls(byte[] a,int p,int end) {
        if(p+9>end || u8(a,p)!=22 || u8(a,p+1)!=3) return "";
        int recordEnd=p+5+u16(a,p+3); if(recordEnd>end || u8(a,p+5)!=1) return "";
        int helloEnd=p+9+u24(a,p+6); if(helloEnd>recordEnd) return "";
        p+=9+34; if(p>=helloEnd) return "";
        p+=1+u8(a,p); if(p+2>helloEnd) return "";
        p+=2+u16(a,p); if(p>=helloEnd) return "";
        p+=1+u8(a,p); if(p+2>helloEnd) return "";
        int extEnd=p+2+u16(a,p); p+=2; if(extEnd>helloEnd) return "";
        while(p+4<=extEnd) {
            int type=u16(a,p), len=u16(a,p+2); p+=4; if(p+len>extEnd) return "";
            if(type==0 && len>=5) {
                int listEnd=p+2+u16(a,p); if(listEnd!=p+len) return "";
                int q=p+2;
                while(q+3<=listEnd) {
                    int kind=u8(a,q), size=u16(a,q+1); q+=3; if(q+size>listEnd) return "";
                    if(kind==0) return cleanDomain(new String(a,q,size,StandardCharsets.US_ASCII)); q+=size;
                }
            }
            p+=len;
        }
        return "";
    }
    static Packet parse(Frame f) {
        byte[] a=f.data(); int n=a.length;
        if(n<14) return null;
        int type=u16(a,12), p=14;
        for(int i=0;i<2 && (type==0x8100 || type==0x88a8);i++) { if(p+4>n)return null; type=u16(a,p+2);p+=4; }
        if(type!=0x0800 || p+20>n || u8(a,p)>>4!=4) return null;
        int ihl=(u8(a,p)&15)*4, total=u16(a,p+2);
        if(ihl<20 || total<ihl || p+ihl>n) return null;
        // Skip all fragmented datagrams: transport headers may not be available.
        if((u16(a,p+6)&0x3fff)!=0) return null;
        int end=Math.min(n,p+total), number=u8(a,p+9);
        String src=ip(a,p+12), dst=ip(a,p+16), proto="IP-"+number, app=proto, domain="";
        int sp=0,dp=0,seq=0,flags=0; p+=ihl;
        if(number==6) {
            if(p+20>end) return null;
            sp=u16(a,p); dp=u16(a,p+2); int off=(u8(a,p+12)>>4)*4;
            if(off<20 || p+off>end) return null;
            flags=u8(a,p+13); seq=ByteBuffer.wrap(a,p+4,4).getInt()+((flags&2)!=0?1:0);
            p+=off; proto="TCP"; app="TCP";
            if(sp==53 || dp==53) { app="DNS (port)"; if(p+2<=end && p+2+u16(a,p)<=end) domain=dns(a,p+2,p+2+u16(a,p)); }
            else { domain=tls(a,p,end); if(!domain.isEmpty()) app="TLS (SNI)"; else {
                domain=Applications.httpHost(a,p,end);
                if(!domain.isEmpty()) app="HTTP (Host)";
                else if(sp==443||dp==443) app="HTTPS (port)";
                else if(sp==80||dp==80) app="HTTP (port)";
            } }
        } else if(number==17) {
            if(p+8>end || u16(a,p+4)<8) return null;
            sp=u16(a,p);dp=u16(a,p+2);end=Math.min(end,p+u16(a,p+4));p+=8;proto="UDP";app="UDP";
            if(sp==53||dp==53) { app="DNS (port)";domain=dns(a,p,end); } else if(sp==443||dp==443) app="QUIC/HTTPS (port)";
        } else if(number==1) { proto="ICMP";app=proto; }
        return new Packet(src,dst,sp,dp,proto,app,domain,f.time(),n,f.wireLength(),(number==6 || number==17 || number==50) ? end-p : 0,p,seq,(flags&0x12)==2,(flags&5)!=0);
    }
    static String quote(String s) {
        StringBuilder b=new StringBuilder("\""); for(char c:s.toCharArray()) {
            if(c=='"'||c=='\\') b.append('\\').append(c);
            else if(c<32) b.append(String.format("\\u%04x",(int)c)); else b.append(c);
        } return b.append('"').toString();
    }
    static String jsonMap(Map<String,Long> map) {
        StringJoiner j=new StringJoiner(",","{","}"); map.forEach((k,v)->j.add(quote(k)+":"+v)); return j.toString();
    }
    static String jsonDomains(Set<String> domains) {
        StringJoiner j=new StringJoiner(",","[","]"); for(String d:domains)j.add(quote(d)); return j.toString();
    }
    static boolean match(Flow f,String ip,String domain,String proto) {
        boolean ipMatch=ip.isEmpty()||f.source.equals(ip)||f.dest.equals(ip);
        boolean domainMatch=domain.isEmpty()||f.domains.stream().anyMatch(d->d.equals(domain)||d.endsWith("."+domain));
        return ipMatch && domainMatch && (proto.isEmpty()||f.protocol.equalsIgnoreCase(proto));
    }
    static void run(String[] args) throws Exception {
        if(args.length<1) throw new IllegalArgumentException("Usage: java -jar dpi-engine.jar input.pcap [--lbs N] [--fps N] [--app NAME] [--block-app NAME] [--block-ip IP] [--block-domain WORD] [--ip IP] [--domain DOMAIN] [--protocol TCP] [--export output.pcap]");
        Path input=Path.of(args[0]), output=null; int threads=Math.min(4,Runtime.getRuntime().availableProcessors());
        String ip="",domain="",proto="";
        Rules rules=new Rules();
        int lbs=1, firstOption=1, liveOffset=-1;
        if(args.length>1 && !args[1].startsWith("--")) {
            output=Path.of(args[1]);
            firstOption=2;
        }
        for(int i=firstOption;i<args.length;i+=2) {
            if(i+1>=args.length) throw new IllegalArgumentException("Missing option value");
            String v=args[i+1]; switch(args[i]) {
                case "--live-offset" -> liveOffset=Integer.parseInt(v);
                case "--lbs" -> lbs=Integer.parseInt(v);
                case "--app" -> rules.include=Rules.app(v);
                case "--block-app" -> rules.apps.add(Rules.app(v));
                case "--block-ip" -> rules.ips.add(Rules.ip(v));
                case "--block-domain" -> {
                    String word=cleanDomain(v);
                    if(word.isEmpty()) throw new IllegalArgumentException("Invalid domain rule");
                    rules.domains.add(word);
                }
                case "--threads", "--fps" -> threads=Integer.parseInt(v);
                case "--ip" -> ip=Rules.ip(v);
                case "--domain" -> {domain=cleanDomain(v); if(domain.isEmpty())throw new IllegalArgumentException("Invalid domain");}
                case "--protocol" -> proto=v.toUpperCase(Locale.ROOT);
                case "--export" -> output=Path.of(v);
                default -> throw new IllegalArgumentException("Unknown option: "+args[i]);
            }
        }
        if(lbs<1 || lbs>16) throw new IllegalArgumentException("Dispatchers must be 1–16");
        if(threads<1||threads>32)throw new IllegalArgumentException("Threads must be 1–32");
        if(output!=null && (input.toAbsolutePath().normalize().equals(output.toAbsolutePath().normalize()) || (Files.exists(output)&&Files.isSameFile(input,output)))) throw new IllegalArgumentException("Output cannot overwrite input");
        long start=System.nanoTime(); Capture cap=read(input); int count=cap.frames().size(); Packet[] packets=new Packet[count];
        int[] dispatch=new int[lbs], loads=new int[threads];
        Map<String,Flow> flows=Pipeline.inspect(cap,packets,lbs,threads,dispatch,loads);
        // Earlier frames provide context for identification, but were already counted.
        if (liveOffset >= 0) {
            if (liveOffset > count) throw new IllegalArgumentException("Invalid live offset");
            for (int i=liveOffset; i<count; i++) {
                Packet packet=packets[i];
                if (packet!=null) flows.get(packet.key()).freshPackets++;
            }
        }
        Identification.enrich(cap,packets,flows);
        long parsed=0, bytes=0, selected=0, blocked=0;
        Map<String,Long> protocols=new TreeMap<>(), applications=new TreeMap<>();
        Set<String> chosen=new HashSet<>();
        for(Flow f:flows.values()) {
            if(f.tunnel!=null && f.tunnel.strength>0 && f.domains.isEmpty())
                f.application=f.tunnel.protocol;
            else f.tunnel=null;
            parsed+=f.packets;
            bytes+=f.bytes;
            protocols.merge(f.protocol,f.packets,Long::sum);
            String label=f.services.isEmpty()?f.application:String.join(" + ",f.services);
            applications.merge(label,f.packets,Long::sum);
            f.blocked=rules.blocked(f);
            if(f.blocked) blocked+=f.packets;
            else if(match(f,ip,domain,proto) && rules.included(f)) {
                chosen.add(f.key);
                selected+=f.packets;
            }
        }
        if(output!=null) Pipeline.export(output,cap,packets,chosen);
        double ms=(System.nanoTime()-start)/1e6;
        StringBuilder json=new StringBuilder("{");
        StringJoiner catalog=new StringJoiner(",","{","}");
        Set<String> hosts=new TreeSet<>();
        for(Flow flow:flows.values()) if(flow.application.startsWith("DNS")) hosts.addAll(flow.domains);
        for(String host:hosts){
            String service=Applications.identify(host);
            if(!service.isEmpty()) catalog.add(quote(host)+":"+quote(service));
        }
        json.append("\"dns_catalog\":").append(catalog).append(',');
        json.append("\"load_balancers\":").append(lbs)
            .append(",\"dispatcher_frames\":").append(Arrays.toString(dispatch))
            .append(",\"worker_packets\":").append(Arrays.toString(loads))
            .append(",\"rules\":{\"block_app\":").append(jsonDomains(rules.apps))
            .append(",\"block_ip\":").append(jsonDomains(new TreeSet<>(rules.ips)))
            .append(",\"block_domain\":").append(jsonDomains(new TreeSet<>(rules.domains))).append('}')
            .append(",\"applications\":").append(jsonMap(applications))
            .append(",\"blocked_packets\":").append(blocked).append(',');
        json.append("\"total_packets\":").append(count).append(",\"parsed_packets\":").append(parsed).append(",\"skipped_packets\":").append(count-parsed).append(",\"captured_bytes\":").append(bytes).append(",\"flow_count\":").append(flows.size()).append(",\"selected_packets\":").append(selected).append(",\"selected_flows\":").append(chosen.size()).append(",\"threads\":").append(threads).append(",\"elapsed_ms\":").append(ms).append(",\"protocols\":").append(jsonMap(protocols)).append(",\"flows\":[");
        boolean first=true; for(Flow f:flows.values()) {
            if(!first)json.append(',');first=false;
            json.append("{");
            if(f.tunnel!=null) {
                json.append("\"tunnel\":{\"protocol\":").append(quote(f.tunnel.protocol))
                    .append(",\"reason\":").append(quote(f.tunnel.reason))
                    .append(",\"server_hint\":").append(quote(f.tunnel.peer)).append("},");
            }
            json.append("\"key\":").append(quote(f.key)).append(",\"source\":").append(quote(f.source)).append(",\"destination\":").append(quote(f.dest)).append(",\"source_port\":").append(f.sport).append(",\"destination_port\":").append(f.dport).append(",\"protocol\":").append(quote(f.protocol)).append(",\"application\":").append(quote(f.application)).append(",\"first_seen\":").append(f.first)
                .append(",\"last_seen\":").append(f.last)
                .append(",\"syn\":").append(f.syn).append(",\"closed\":").append(f.closed)
                .append(",\"reassembled\":").append(f.reassembled)
                .append(liveOffset<0 ? "" : ",\"fresh_packets\":"+f.freshPackets).append(",\"services\":").append(jsonDomains(f.services)).append(",\"blocked\":").append(f.blocked).append(",\"domains\":").append(jsonDomains(f.domains)).append(",\"packets\":").append(f.packets).append(",\"bytes\":").append(f.bytes).append(",\"wire_bytes\":").append(f.wireBytes).append(",\"directional\":").append(Arrays.toString(f.directional)).append(",\"max_gap_us\":").append(f.maxGapUs).append(",\"duration_seconds\":").append(f.last-f.first).append(",\"selected\":").append(chosen.contains(f.key)).append('}');
        }
        System.out.writeBytes(json.append("]}\n").toString().getBytes(StandardCharsets.UTF_8));
        System.out.flush();
    }
    public static void main(String[] args) {
        try {run(args);} catch(Exception e) {System.err.println("Analysis failed: "+e.getMessage());System.exit(1);}
    }
}
