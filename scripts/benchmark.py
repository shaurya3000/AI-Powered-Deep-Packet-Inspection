"""Measure local wall-clock and Java-reported analysis times. No claimed speedup."""
from pathlib import Path
import argparse, json, subprocess, time, statistics
ROOT=Path(__file__).resolve().parents[1]
parser=argparse.ArgumentParser();parser.add_argument('capture',nargs='?',default=str(ROOT/'captures/sample.pcap'));parser.add_argument('--runs',type=int,default=5);args=parser.parse_args()
if args.runs<1:parser.error('--runs must be positive')
for threads in (1,2,4):
    wall=[];engine=[]
    for _ in range(args.runs):
        start=time.perf_counter();r=subprocess.run(['java','-jar',str(ROOT/'engine/target/dpi-engine.jar'),args.capture,'--threads',str(threads)],capture_output=True,text=True,check=True);wall.append((time.perf_counter()-start)*1000);data=json.loads(r.stdout);engine.append(data['elapsed_ms'])
    print(f'{threads} worker(s): {data["total_packets"]} frames | median Java analysis {statistics.median(engine):.2f} ms | median process wall time {statistics.median(wall):.2f} ms')
