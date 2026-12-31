package dpi;

import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

/** Passive client Initial inspection using public RFC 9001/9369 salts only. */
final class Quic {
    static byte[] hex(String s){return HexFormat.of().parseHex(s);}
    static byte[] hmac(byte[] k,byte[] v)throws Exception{
        Mac m=Mac.getInstance("HmacSHA256");m.init(new SecretKeySpec(k,"HmacSHA256"));return m.doFinal(v);
    }
    static byte[] expand(byte[] k,String label,int n)throws Exception{
        byte[] l=("tls13 "+label).getBytes(StandardCharsets.US_ASCII);
        ByteBuffer b=ByteBuffer.allocate(5+l.length);b.putShort((short)n).put((byte)l.length).put(l).put((byte)0).put((byte)1);
        return Arrays.copyOf(hmac(k,b.array()),n);
    }
    static long var(ByteBuffer b){int x=b.get()&255,n=1<<(x>>>6);long v=x&63;while(--n>0)v=(v<<8)|(b.get()&255);return v;}
    static void skip(ByteBuffer b,long n){if(n<0||n>b.remaining())throw new IllegalArgumentException();b.position(b.position()+(int)n);}
    static String hostname(byte[] raw,int offset,int size){
        try {
            if(Identification.initial(raw,offset,size).isEmpty())return "";
            byte[] a=Arrays.copyOfRange(raw,offset,offset+size);
            ByteBuffer b=ByteBuffer.wrap(a);b.get();int version=b.getInt();boolean v2=version!=1;
            byte[] dcid=new byte[b.get()&255];b.get(dcid);skip(b,b.get()&255);skip(b,var(b));long len=var(b);int pn=b.position();
            if(dcid.length<8||len>b.remaining()||pn+20>pn+len)return "";
            byte[] salt=hex(v2?"0dede3def700a6db819381be6e269dcbf9bd2ed9":"38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
            byte[] secret=expand(hmac(salt,dcid),"client in",32);String prefix=v2?"quicv2 ":"quic ";
            Cipher hp=Cipher.getInstance("AES/ECB/NoPadding");hp.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(expand(secret,prefix+"hp",16),"AES"));
            byte[] mask=hp.doFinal(Arrays.copyOfRange(a,pn+4,pn+20));a[0]^=(byte)(mask[0]&15);
            if((a[0]&12)!=0)return "";int n=(a[0]&3)+1;long number=0;
            for(int i=0;i<n;i++){a[pn+i]^=mask[i+1];number=(number<<8)|(a[pn+i]&255);}
            byte[] iv=expand(secret,prefix+"iv",12);for(int i=0;i<8;i++)iv[11-i]^=(byte)(number>>>(8*i));
            Cipher g=Cipher.getInstance("AES/GCM/NoPadding");g.init(Cipher.DECRYPT_MODE,new SecretKeySpec(expand(secret,prefix+"key",16),"AES"),new GCMParameterSpec(128,iv));
            g.updateAAD(a,0,pn+n);byte[] plain=g.doFinal(a,pn+n,(int)len-n);
            return crypto(plain);
        }catch(Exception e){return "";}
    }
    static String crypto(byte[] plain){
        ByteBuffer b=ByteBuffer.wrap(plain);byte[] data=new byte[16384];BitSet seen=new BitSet(data.length);
        while(b.hasRemaining()){
            long t=var(b);if(t==0||t==1)continue;
            if(t==2||t==3){var(b);var(b);long ranges=var(b);var(b);if(ranges>256)return "";while(ranges-->0){var(b);var(b);}if(t==3){var(b);var(b);var(b);}continue;}
            if(t!=6)break;
            long at=var(b),n=var(b);if(at>data.length||n>data.length-at||n>b.remaining())return "";
            for(int i=(int)at;i<at+n;i++){byte x=b.get();if(seen.get(i)&&data[i]!=x)return "";data[i]=x;seen.set(i);}
        }
        int end=seen.nextClearBit(0);if(end<4||data[0]!=1)return "";int size=4+Main.u24(data,1);if(size>end)return "";
        byte[] record=new byte[size+5];record[0]=22;record[1]=3;record[2]=3;record[3]=(byte)(size>>>8);record[4]=(byte)size;System.arraycopy(data,0,record,5,size);
        return Main.tls(record,0,record.length);
    }
}
