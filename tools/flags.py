"""Regenerate the embedded flag atlas from an unpacked flag-icons 7.3.2 package."""
import json
from pathlib import Path
import subprocess
import sys


root = Path(sys.argv[1])
entries = json.loads((root / 'country.json').read_bytes())
flags = [e for e in entries if len(e['code']) == 2]
files = '\n'.join(str(root / e['flag_4x3']) for e in flags)
subprocess.run([sys.argv[2]], input=files.encode(), check=True)
with Path('assets/flags.txt').open('w') as out:
    for flag in flags:
        print(flag['code'].upper(), flag['name'], file=out)
