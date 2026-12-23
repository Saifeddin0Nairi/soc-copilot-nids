"""Rebuild models/hashes.json and pin its digest in cascade.py. Run after changing any artifact."""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cascade import sha256_of  # noqa: E402

PATTERNS = ['models/*.keras', 'models/*.json', 'metrics/*.json', 'reports/*.csv', 'sample_flows.csv']

files = sorted({p for pattern in PATTERNS for p in ROOT.glob(pattern) if p.name != 'hashes.json'})
manifest = {p.relative_to(ROOT).as_posix(): sha256_of(p) for p in files}
path = ROOT / 'models' / 'hashes.json'
path.write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8', newline='\n')

code = ROOT / 'cascade.py'
text = code.read_text(encoding='utf-8')
text = re.sub(r"^MANIFEST_SHA256 = .*$", f"MANIFEST_SHA256 = '{sha256_of(path)}'", text, count=1, flags=re.M)
code.write_text(text, encoding='utf-8', newline='\n')
print(f'{len(manifest)} artifacts recorded, digest pinned in cascade.py')
