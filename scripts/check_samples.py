"""Private acceptance runner: supply the original archive yourself; no handouts bundled.
Only displays member names, result counts, and evidence paths, not flag values or keys.
"""
import argparse, sys, zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from engine import analyze, Options
p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('--prefix',default='KTMTY{');a=p.parse_args()
checks={'welcome.eml':'ZIP member: flag.txt','recipe.txt':'Chef stack output','evidence.json':'ECDSA repeated-r;','ciphertext.hex':'Prefix-guided repeating XOR'}
failed=0;values=set()
with zipfile.ZipFile(a.archive) as z:
    for name,method in checks.items():
        if name not in z.namelist():print(name,': MISSING');failed+=1;continue
        r=analyze(z.read(name),Options(prefix=a.prefix,depth=4,seconds=5),name)
        candidates=[f for f in r['flags'] if any(s.startswith(method) for s in f['path']) and f['evidence_rank']>=2]
        if candidates: values.add(candidates[0]['value']);print(name,': PASS —',' → '.join(candidates[0]['path']))
        else: failed+=1;print(name,': FAIL')
    print('certs/: manual service challenge; not contacted')
raw=a.archive.read_bytes();r=analyze(raw,Options(prefix=a.prefix,depth=4,seconds=8),'archive')
if len(values)==4 and values.issubset({f['value'] for f in r['flags'][:4]}): print('Whole archive: PASS — all four recovered in top four')
else: failed+=1;print('Whole archive: FAIL')
print('Offline sample check:', 'PASS' if not failed else 'FAIL')
raise SystemExit(bool(failed))
