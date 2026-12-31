package dpi;

import java.util.*;
import java.nio.charset.StandardCharsets;

final class Applications {
    private static final Map<String,String> names = new HashMap<>();
    private static void register(String name, String domains) {
        for (String domain : domains.split(" ")) names.put(domain, name);
    }
    static {
        register("YouTube","youtube.com youtu.be ytimg.com googlevideo.com youtube-nocookie.com youtubei.googleapis.com youtube.googleapis.com yt3.ggpht.com youtubeeducation.com");
        register("Facebook","facebook.com fbcdn.net fb.com messenger.com");
        register("Instagram","instagram.com cdninstagram.com");
        register("TikTok","tiktok.com tiktokcdn.com tiktokv.com");
        register("Google","google.com gstatic.com googleapis.com googleusercontent.com");
        register("GitHub","github.com githubusercontent.com githubassets.com github.io");
        register("Netflix","netflix.com nflxvideo.net nflximg.net");
        register("Amazon","amazon.com amazon.in");
        register("Microsoft","microsoft.com office.com live.com");
        register("Twitter","twitter.com x.com twimg.com");
        register("WhatsApp","whatsapp.com whatsapp.net");
        register("Spotify","spotify.com scdn.co");
        register("Discord","discord.com discord.gg discordapp.com");
        register("Telegram","telegram.org t.me");
        register("Apple","apple.com icloud.com");
        register("Cloudflare","cloudflare.com");
        register("Reddit","reddit.com redd.it");
        register("LinkedIn","linkedin.com licdn.com");
        register("Zoom","zoom.us");
    }
    static String identify(String host) {
        while (!host.isEmpty()) {
            String match = names.get(host);
            if (match != null) return match;
            int dot = host.indexOf('.');
            if (dot < 0) break;
            host = host.substring(dot+1);
        }
        return "";
    }

    // Accept only complete request headers. Never inspect bodies for a Host field.
    static String httpHost(byte[] bytes, int start, int end) {
        if (end-start < 16 || bytes[start] < 'A' || bytes[start] > 'Z') return "";
        String text = new String(bytes,start,Math.min(end-start,16384),StandardCharsets.US_ASCII);
        int stop = text.indexOf("\r\n\r\n");
        if (stop < 0) return "";
        String[] lines = text.substring(0,stop).split("\r\n");
        if (!lines[0].matches("[A-Z]{3,16} [^\\s]+ HTTP/1\\.[01]")) return "";
        String host = "";
        for (int i=1; i<lines.length; i++) {
            if (!lines[i].regionMatches(true,0,"Host:",0,5)) continue;
            if (!host.isEmpty()) return "";
            String value = lines[i].substring(5).trim();
            int colon = value.indexOf(':');
            if (colon >= 0) {
                String port = value.substring(colon+1);
                if (!port.matches("[0-9]{1,5}") || Integer.parseInt(port)>65535) return "";
                value = value.substring(0,colon);
            }
            host = Main.cleanDomain(value);
            if (host.isEmpty()) return "";
        }
        return host;
    }
}
