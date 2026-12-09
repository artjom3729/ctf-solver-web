#!/usr/bin/env python3
"""Build a self-contained GitHub Pages site with pinned Pyodide runtime.
The build needs internet once, or --runtime-dir with a matching full distribution.
No external runtime calls or Python server are needed by the deployed site.
"""
import argparse
import hashlib
import json
import shutil
import sys
import urllib.request
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
VERSION='0.27.7'
CDN=f'https://cdn.jsdelivr.net/pyodide/v{VERSION}/full/'
CORE=('pyodide.js','pyodide.asm.js','pyodide.asm.wasm','python_stdlib.zip','pyodide-lock.json')
PACKAGES=('lzma','hashlib')


def get_asset(name, dest, runtime_dir=None, sha=None):
    if Path(name).name != name or name in ('.','..'):
        raise ValueError(f'Unexpected runtime asset name: {name}')
    target=dest/name
    if runtime_dir is not None:
        shutil.copyfile(runtime_dir/name,target)
    else:
        print(f'Fetching pinned runtime: {name}',flush=True)
        req=urllib.request.Request(CDN+name,headers={'User-Agent':'CTF-Workbench-build/3.0'})
        with urllib.request.urlopen(req,timeout=120) as response,target.open('wb') as out:
            shutil.copyfileobj(response,out)
    if sha and hashlib.sha256(target.read_bytes()).hexdigest()!=sha:
        raise ValueError(f'Runtime package checksum mismatch: {name}')
    if target.stat().st_size==0:
        raise ValueError(f'Empty runtime asset: {name}')


def install_runtime(dest,runtime_dir):
    dest.mkdir(parents=True,exist_ok=True)
    for name in CORE: get_asset(name,dest,runtime_dir)
    lock=json.loads((dest/'pyodide-lock.json').read_text())
    if lock['info']['version'] != VERSION:
        raise ValueError(f'Expected Pyodide {VERSION}; found {lock["info"]["version"]}')
    packages=lock['packages']; done=set()
    def add(name):
        key=name.lower().replace('_','-')
        # Lockfile keys may preserve underscores in this release.
        key=key if key in packages else name
        if key in done:return
        pkg=packages[key];done.add(key)
        for dep in pkg.get('depends',[]):add(dep)
        get_asset(pkg['file_name'],dest,runtime_dir,pkg.get('sha256'))
    for name in PACKAGES:add(name)
    print('Bundled optional stdlib dependencies:',', '.join(sorted(done)))


def build(out,runtime_dir=None,assets_only=False):
    out=out.resolve()
    if out==ROOT or out in ROOT.parents or out.name not in ('dist','site','test-dist'):
        raise ValueError('Use a dedicated build directory named dist, site or test-dist.')
    if out.exists():
        if any(out.iterdir()) and not (out/'.workbench-build').is_file():
            raise ValueError(f'Refusing to overwrite an unrelated directory: {out}')
        shutil.rmtree(out)
    out.mkdir(parents=True)
    (out/'.workbench-build').touch()
    for name in ('app.js','style.css','favicon.svg','wiki.json'):
        shutil.copyfile(ROOT/'static'/name,out/name)
    for name in ('engine.py','browser_bridge.py','sample_formats.py','tool_advisor.py'):
        shutil.copyfile(ROOT/name,out/name)
    for name in ('worker.js','pages-mode.js','offline.js'):
        shutil.copyfile(ROOT/'pages'/name,out/name)
    html=(ROOT/'static'/'index.html').read_text()
    for a,b in {'href="/favicon.svg"':'href="./favicon.svg"','href="/style.css"':'href="./style.css"','src="/app.js"':'src="./app.js"','href="/"':'href="./index.html"','href="/file"':'href="./index.html"','href="/text"':'href="./text.html"','href="/wiki"':'href="./wiki.html"'}.items():html=html.replace(a,b)
    html=html.replace('<script src="./app.js" defer></script>','<script src="./pages-mode.js" defer></script><script src="./app.js" defer></script><script src="./offline.js" defer></script>')
    html=html.replace('<div class="local"><i></i> OFFLINE READY</div>','<div class="local"><i></i> <span id="offline-state">PREPARING OFFLINE CACHE…</span></div>')
    html=html.replace('All articles available offline.','Articles are cached after the offline indicator is ready.')
    # CSP denies outbound cross-origin data access. WASM compilation is explicitly allowed.
    html=html.replace('<meta charset="utf-8">','<meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' \'wasm-unsafe-eval\'; style-src \'self\'; img-src \'self\' data:; connect-src \'self\'; worker-src \'self\' blob:; object-src \'none\'; base-uri \'none\'; form-action \'none\'">')
    for filename,page in [('index.html','file'),('text.html','text'),('wiki.html','wiki')]:
        content=html.replace('<body>',f'<body data-view="{page}">')
        (out/filename).write_text(content,encoding='utf-8')
    (out/'.nojekyll').touch()
    shutil.copyfile(ROOT/'LICENSE',out/'LICENSE')
    # In production the complete runtime is mandatory; assets_only is for tests of paths/UI only.
    if not assets_only: install_runtime(out/'runtime',runtime_dir)
    assets=sorted(p.relative_to(out).as_posix() for p in out.rglob('*') if p.is_file() and p.name not in ('.nojekyll','.workbench-build'))
    digest=hashlib.sha256()
    for rel in assets:digest.update(rel.encode());digest.update(hashlib.sha256((out/rel).read_bytes()).digest())
    sw=(ROOT/'pages'/'sw-template.js').read_text().replace("const CACHE = '__CACHE_NAME__';",f"const CACHE = 'ctf-workbench:'+self.registration.scope+':{digest.hexdigest()[:16]}';").replace('__ASSETS__',json.dumps(assets))
    (out/'sw.js').write_text(sw,encoding='utf-8')
    print(f'Built {out} ({len(assets)} precached files, {sum((out/a).stat().st_size for a in assets):,} bytes).')
    if assets_only:print('ASSETS ONLY: decoder runtime is intentionally absent; do not deploy.')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out',type=Path,default=ROOT/'dist')
    p.add_argument('--runtime-dir',type=Path,help='Existing unpacked Pyodide 0.27.7 full distribution')
    p.add_argument('--assets-only',action='store_true',help='Tests only; no runtime')
    a=p.parse_args();build(a.out,a.runtime_dir,a.assets_only)
