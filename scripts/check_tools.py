#!/usr/bin/env python3
"""Report PATH and package metadata; does not execute tools or install software."""
import argparse,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from native_tools import inventory
p=argparse.ArgumentParser(description=__doc__);p.add_argument('--json',action='store_true');a=p.parse_args();r=inventory()
if a.json: print(json.dumps(r,indent=2))
else:
    for heading,key in [('Native applications','commands'),('Optional Python libraries','libraries')]:
        print('\n'+heading)
        for item in r[key]: print(f"{item['name']:<25} {item['status']}")
    print('\n'+r['note'])
