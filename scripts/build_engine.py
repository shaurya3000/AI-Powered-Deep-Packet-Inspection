"""Build the dependency-free Java engine using JDK 17+ (no Maven required)."""
from pathlib import Path
import subprocess
root = Path(__file__).resolve().parents[1]
engine = root / 'engine'
classes = engine / 'target' / 'classes'
classes.mkdir(parents=True, exist_ok=True)
sources = list((engine / 'src/main/java').rglob('*.java'))
subprocess.run(['javac', '--release', '17', '-encoding', 'UTF-8', '-d', str(classes), *map(str,sources)], check=True)
subprocess.run(['jar','--create','--file',str(engine/'target/dpi-engine.jar'),'--main-class','dpi.Main','-C',str(classes),'.'],check=True)
print('Built engine/target/dpi-engine.jar')
