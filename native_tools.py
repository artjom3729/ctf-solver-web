"""Opt-in, loopback-only native inspection. No shell, user arguments, target execution,
network scanning, password cracking or writes to uploaded evidence. Not a sandbox.
Run inside a disposable VM with trusted installed tools; parsers may have vulnerabilities.
"""
import base64, hashlib, os, re, selectors, shutil, signal, subprocess, sys, tempfile, time
from dataclasses import replace
from pathlib import Path
from importlib.metadata import version, PackageNotFoundError
from engine import analyze, flags, english_score, identify, preview, MAX_INPUT
from tool_catalog import TOOLS, LIBRARIES

MAX_OUTPUT=96*1024
# Each command uses the controlled name 'artifact', not the supplied filename.
# No extraction options, loading of scripts, network targets or credential guesses.
SPECS=(
 ('file',('file','-b','artifact'),('all',)),
 ('strings',('strings','-a','-n','4','artifact'),('all',)),
 ('strings UTF-16LE',('strings','-a','-e','l','-n','4','artifact'),('all',)),
 ('xxd',('xxd','-g','1','-l','512','artifact'),('all',)),
 ('readelf',('readelf','-h','-l','-S','-s','-d','artifact'),('elf',)),
 ('objdump',('objdump','-p','artifact'),('elf','pe')),
 ('patchelf',('patchelf','--print-interpreter','artifact'),('elf',)),
 ('exiftool',('exiftool','-a','-G1','-s','artifact'),('image','media','pdf')),
 ('pngcheck',('pngcheck','-v','artifact'),('png',)),
 ('tesseract',('tesseract','artifact','stdout'),('image',)),
 ('OpenCV QR', (sys.executable,'-I',str(Path(__file__).with_name('native_image.py'))),('image',)),
 ('tshark',('tshark','-n','-r','artifact','-c','500','-T','fields','-e','frame.number','-e','_ws.col.Protocol','-e','data.data'),('pcap',)),
 ('tcpdump',('tcpdump','-nn','-r','artifact','-c','100'),('pcap',)),
 ('jq',('jq','-r','.. | strings','artifact'),('json',)),
 ('sqlite3',('sqlite3','-readonly','-init','/dev/null','artifact','.schema'),('sqlite',)),
 ('ffprobe',('ffprobe','-v','error','-protocol_whitelist','file','-show_format','-show_streams','artifact'),('media',)),
 ('checksec',('checksec','--file=artifact'),('elf',)),
 ('zsteg',('zsteg','artifact'),('png','bmp')),
 ('binwalk',('binwalk','artifact'),('all',)),
)

def inventory():
    commands=[]
    for t in TOOLS:
        exe=t['exe']; found=shutil.which(exe)
        status='found on PATH' if found else 'not on PATH'
        if t['name']=='SecLists': status='data directory found' if Path('/usr/share/seclists').is_dir() else 'standard data directory not found'
        if t['name']=='GEF': status='manual extension check required'
        if t['name']=='CyberChef': status='manual offline HTML check required' if not found else 'launcher found; verify offline assets'
        commands.append({'name':t['name'],'status':status})
    libraries=[]
    for name,dist,_,_ in LIBRARIES:
        try: status=version(dist)
        except PackageNotFoundError: status='not installed in this Python environment'
        libraries.append({'name':name,'distribution':dist,'status':status})
    return {'commands':commands,'libraries':libraries,'note':'PATH / package metadata checks only; not a functional or compatibility test.'}

def tags(data, filename):
    k=identify(data).lower(); n=filename.lower(); result={'all'}
    for needle,tag in [('elf','elf'),('dos/pe','pe'),('png','png'),('bmp','bmp'),('image','image'),('pdf','pdf'),('pcap','pcap'),('sqlite','sqlite'),('audio','media'),('riff','media'),('ogg','media'),('flac','media')]:
        if needle in k: result.add(tag)
    if n.endswith(('.mp4','.mp3','.mkv','.avi','.mov')) and data[4:8]==b'ftyp': result.add('media')
    if data.lstrip().startswith((b'{',b'[')): result.add('json')
    return result

def run_command(argv, folder, timeout):
    exe=shutil.which(argv[0])
    if not exe: return 'missing',b''
    # Separate process group so time/output limits stop descendants as well.
    env={'PATH':os.defpath+':/usr/local/bin','HOME':str(folder),'TMPDIR':str(folder),'LANG':'C','LC_ALL':'C','XDG_CONFIG_HOME':str(folder),'XDG_CACHE_HOME':str(folder)}
    proc=subprocess.Popen([exe,*argv[1:]],cwd=folder,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
    deadline=time.monotonic()+timeout; buf=bytearray(); status='completed'
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            while True:
                left=deadline-time.monotonic()
                if left<=0: status='timeout'; break
                if not sel.select(left): status='timeout'; break
                chunk=os.read(proc.stdout.fileno(),min(8192,MAX_OUTPUT-len(buf)))
                if not chunk: break
                buf.extend(chunk)
                if len(buf)>=MAX_OUTPUT: status='output capped'; break
        if status=='completed':
            try:
                code=proc.wait(timeout=max(.01,deadline-time.monotonic()))
                if code: status=f'exit {code}'
            except subprocess.TimeoutExpired: status='timeout'
    finally:
        # Kill the group even if its parent exited and a child inherited stdout.
        try: os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError: pass
        proc.wait(); proc.stdout.close()
    return status,bytes(buf)

def ocr_candidates(out,opt):
    """Explicitly marked OCR normalization hypotheses, never silently change output."""
    if opt.mode=='english': return []
    prefix=opt.prefix.rstrip('{') if opt.prefix else None
    pattern=(re.escape(prefix) if prefix else r'[A-Za-z][A-Za-z0-9_-]{1,31}')+r'[ \t]*\{[ \t]*([^{}\r\n]{1,200}?)[ \t]*\}'
    out_candidates=[]
    for m in re.finditer(pattern,out.decode('utf-8','replace'),re.I):
        head=prefix if prefix else m.group(0).split('{',1)[0].rstrip()
        candidate=head+'{'+m.group(1).strip()+'}'
        if candidate!=m.group(0) and candidate not in out_candidates:out_candidates.append(candidate)
    return out_candidates[:20]

def enrich(report,data,opt,filename,budget=15):
    if len(data)>MAX_INPUT: raise ValueError('Input too large')
    start=time.monotonic(); deadline=start+budget; logs=[]; known={f['value']:f for f in report['flags']}; existing={r['sha256'] for r in report['results']}; next_id=max((r['id'] for r in report['results']),default=0)+1
    selected=tags(data,filename)
    with tempfile.TemporaryDirectory(prefix='ctf-native-') as tmp:
        folder=Path(tmp); (folder/'artifact').write_bytes(data); (folder/'artifact').chmod(0o400)
        for name,argv,required in SPECS:
            if not selected.intersection(required): continue
            remain=deadline-time.monotonic()
            if remain<=0: logs.append({'name':name,'status':'budget exhausted'}); continue
            try: status,out=run_command(argv,folder,min(4,remain))
            except (OSError,ValueError) as e: status='launch failed: '+type(e).__name__;out=b''
            if name=='OpenCV QR' and status=='exit 3':status='optional Python libraries missing'
            logs.append({'name':name,'status':status,'bytes':len(out),'preview':preview(out)[:4000] if out else ''})
            # Never elevate partial/error output to verified evidence. Direct matches on successful output only.
            if status not in ('completed','output capped') or not out: continue
            def merge_flags(items):
                for f in items:
                    old=known.get(f['value'])
                    if old is not None:
                        if (f['strength'],f['evidence_rank'])>(old['strength'],old.get('evidence_rank',0)):
                            old.update(f)
                    elif len(report['flags'])<400:
                        known[f['value']]=f; report['flags'].append(f)
            es=english_score(out); matches=flags(out,opt)
            merge_flags([{'value':v,'match':m,'offset':o,'path':['Native '+name+' stdout'],'english_score':es,'strength':3 if m=='prefix + closing brace' else 2 if m=='generic brace pattern' else 1,'evidence_rank':3 if name=='OpenCV QR' and status=='completed' and v.encode() in out.splitlines() else 0,'evidence':'Exact QR decoded text; verify challenge context' if name=='OpenCV QR' and status=='completed' and v.encode() in out.splitlines() else 'Native output candidate; inspect original artifact'} for v,m,o in matches])
            if name=='tesseract':
                for candidate in ocr_candidates(out,opt):
                    merge_flags([{'value':candidate,'match':'OCR normalization hypothesis','offset':0,'path':['Native tesseract stdout','OCR prefix case / brace whitespace normalization'],'english_score':english_score(candidate.encode()),'strength':1,'evidence_rank':0,'evidence':'Unverified OCR guess: check exact case and spacing visually'}])
            digest=hashlib.sha256(out).hexdigest()
            if digest not in existing:
                existing.add(digest); report['results'].append({'id':next_id,'path':['Native '+name+' stdout'],'english_score':es,'clue_score':0,'rank':es+(140 if matches else 0),'flags':[{'value':v,'match':m,'offset':o} for v,m,o in matches],'type':'Tool output','size':len(out),'preview':preview(out),'truncated':len(out)>16000,'data_base64':base64.b64encode(out).decode(),'sha256':digest});next_id+=1
            # Reuse the decoder on short OCR/JSON/strings outputs; bound additional work.
            remain=deadline-time.monotonic()
            if name in ('tesseract','jq','strings UTF-16LE','tshark','OpenCV QR') and len(out)<=16384 and remain>.5 and not any(m=='prefix + closing brace' and v.encode() in out.splitlines() for v,m,_ in matches):
                sub=analyze(out,replace(opt,seconds=min(1.0,remain),depth=min(2,opt.depth),deep=False,max_results=12),name)
                for f in sub['flags']:
                    f['path']=['Native '+name+' stdout']+f['path'];f['evidence_rank']=0;f['evidence']='Decoded native output candidate; verify original evidence'
                merge_flags(sub['flags'])
                for r in sub['results']:
                    if r['sha256'] in existing: continue
                    existing.add(r['sha256']);r['id']=next_id;next_id+=1;r['path']=['Native '+name+' stdout']+r['path'];report['results'].append(r)
    report['flags'].sort(key=lambda f:(f['strength'],f.get('evidence_rank',0),f['english_score'],-len(f['path'])),reverse=True)
    report['results'].sort(key=lambda r:r['rank'],reverse=True)
    report['native']={'enabled':True,'seconds':round(time.monotonic()-start,2),'tools':logs,'note':'Native output is unverified evidence. Commands are fixed; missing tools are skipped. No supplied executable is run.'}
    return report
