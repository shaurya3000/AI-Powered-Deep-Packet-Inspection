package dpi;

import java.util.*;
final class Rules {
    final Set<String> apps=new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
    final Set<String> ips=new HashSet<>(), domains=new HashSet<>();
    String include="";
    static String ip(String value) {
        String[] pieces=value.split("\\.",-1);
        if (pieces.length!=4) throw new IllegalArgumentException("Invalid IPv4 filter");
        for (String piece:pieces)
            if (!piece.matches("0|[1-9][0-9]{0,2}") || Integer.parseInt(piece)>255)
                throw new IllegalArgumentException("Invalid IPv4 filter");
        return value;
    }
    static String app(String value) {
        if (!value.matches("[a-zA-Z0-9][a-zA-Z0-9 ./()_-]{0,63}"))
            throw new IllegalArgumentException("Invalid application label");
        return value;
    }
    boolean blocked(Main.Flow f) {
        if(ips.contains(f.source)||ips.contains(f.dest)||apps.contains(f.application)
                || f.services.stream().anyMatch(apps::contains)) return true;
        for(String host:f.domains)
            for(String word:domains) if(host.contains(word)) return true;
        return false;
    }
    boolean included(Main.Flow f) {
        return include.isEmpty() || include.equalsIgnoreCase(f.application)
            || f.services.stream().anyMatch(include::equalsIgnoreCase);
    }
}
