package dpi;

import dpi.Main.Flow;
import static dpi.Main.*;
import java.util.*;
import java.util.concurrent.*;
import java.nio.file.*;
import java.io.*;

/** Bounded batches. Each symmetric flow key has one owner for the whole capture. */
final class Pipeline {
    static final int BATCH = 2048;
    record Item(int index, Packet packet, String key) {}
    static class Owner {
        final Map<String,Flow> table = new HashMap<>();
        void accept(List<Item> items) {
            for (Item item:items) {
                Flow flow = table.computeIfAbsent(item.key(), k -> new Flow(item.packet()));
                flow.add(item.packet());
            }
        }
    }
    static ThreadPoolExecutor queue(String name, int capacity) {
        return new ThreadPoolExecutor(1,1,0,TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(capacity), task -> new Thread(task,name));
    }
    static Map<String,Flow> inspect(Capture capture, Packet[] packets, int lbs, int workers, int[] dispatch, int[] loads)
            throws Exception {
        List<ExecutorService> routers = new ArrayList<>(), consumers = new ArrayList<>();
        List<Owner> owners = new ArrayList<>();
        for (int i=0; i<lbs; i++) routers.add(queue("dispatcher-"+i,2));
        for (int i=0; i<workers; i++) {
            consumers.add(queue("flow-worker-"+i,2));
            owners.add(new Owner());
        }
        try {
            for (int base=0; base<packets.length; base+=BATCH) {
                int end = Math.min(base+BATCH,packets.length);
                int width = (end-base+lbs-1)/lbs;
                List<Future<Map<Integer,List<Item>>>> jobs = new ArrayList<>();
                for (int r=0; r<lbs; r++) {
                    int from=base+r*width, to=Math.min(end,from+width);
                    if (from>=to) break;
                    dispatch[r]+=to-from;
                    jobs.add(routers.get(r).submit(() -> {
                        Map<Integer,List<Item>> routes = new HashMap<>();
                        for (int i=from; i<to; i++) {
                            Packet p=parse(capture.frames().get(i));
                            if (p==null) continue;
                            packets[i]=p;
                            String key=p.key();
                            int shard=Math.floorMod(key.hashCode(),workers);
                            routes.computeIfAbsent(shard,k -> new ArrayList<>()).add(new Item(i,p,key));
                        }
                        return routes;
                    }));
                }
                // Join contiguous ranges in input order, regardless of dispatch completion order.
                Map<Integer,List<Item>> buckets = new HashMap<>();
                for (var job:jobs) job.get().forEach((id,items) ->
                    buckets.computeIfAbsent(id,k -> new ArrayList<>()).addAll(items));
                List<Future<?>> pending = new ArrayList<>();
                buckets.forEach((id,items) -> pending.add(consumers.get(id).submit(
                    () -> owners.get(id).accept(items))));
                for (var job:pending) job.get();
            }
            for (int id=0; id<workers; id++)
                for (Flow flow:owners.get(id).table.values()) loads[id]+=flow.packets;
            Map<String,Flow> ordered = new LinkedHashMap<>();
            for (Packet p:packets) if (p!=null) {
                String key=p.key();
                ordered.computeIfAbsent(key,k -> owners.get(Math.floorMod(k.hashCode(),workers)).table.get(k));
            }
            return ordered;
        } finally {
            routers.forEach(ExecutorService::shutdownNow);
            consumers.forEach(ExecutorService::shutdownNow);
        }
    }

    static void export(Path path,Capture cap,Packet[] packets,Set<String> selected) throws Exception {
        ExecutorService writer=queue("pcap-writer",2);
        try (OutputStream out=new BufferedOutputStream(Files.newOutputStream(path,StandardOpenOption.CREATE_NEW))) {
            out.write(cap.header());
            Deque<Future<?>> pending=new ArrayDeque<>();
            try {
                for (int i=0; i<packets.length; i+=BATCH) {
                    List<Frame> chunk=new ArrayList<>();
                    for(int k=i;k<Math.min(i+BATCH,packets.length);k++)
                        if(packets[k]!=null && selected.contains(packets[k].key())) chunk.add(cap.frames().get(k));
                    pending.add(writer.submit(() -> {
                        for (Frame f:chunk) { out.write(f.header()); out.write(f.data()); }
                        return null;
                    }));
                    if (pending.size()==2) pending.remove().get();
                }
                while(!pending.isEmpty()) pending.remove().get();
            } finally {
                writer.shutdown();
                writer.awaitTermination(1,TimeUnit.MINUTES);
            }
        } finally { writer.shutdownNow(); }
    }
}
