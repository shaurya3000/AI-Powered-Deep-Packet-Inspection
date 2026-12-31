"""Create a local environment, install dependencies, build and start Django."""
import os
from pathlib import Path
import subprocess
import sys
import venv
ROOT=Path(__file__).resolve().parents[1]

def main():
    env=ROOT/'.venv'
    py=env/('Scripts/python.exe' if os.name=='nt' else 'bin/python')
    if not py.exists():
        print('Creating Python virtual environment...',flush=True)
        venv.EnvBuilder(with_pip=True).create(env)
    check=subprocess.run([str(py),'-c','import django, sklearn, scapy, xgboost, dns.message; assert django.VERSION[:2] == (5,2)'],capture_output=True)
    if check.returncode:
        print('Installing Python requirements...',flush=True)
        subprocess.run([str(py),'-m','pip','install','-r',str(ROOT/'requirements.txt')],check=True)
    subprocess.run([str(py),str(ROOT/'scripts/build_engine.py')],check=True)
    manage=ROOT/'backend/manage.py'
    subprocess.run([str(py),str(manage),'migrate','--noinput'],check=True)
    print('\nOpen http://127.0.0.1:8000/ and upload captures/sample.pcap. Press Ctrl+C to stop.\n',flush=True)
    subprocess.run([str(py),str(manage),'runserver','127.0.0.1:8000','--insecure','--noreload'],check=True)
if __name__=='__main__':
    try:main()
    except KeyboardInterrupt:pass
    except (OSError,subprocess.CalledProcessError) as exc:
        print(f'Setup failed: {exc}. Check Python, JDK 17+ on PATH and internet access.',file=sys.stderr);sys.exit(1)
