"""Bounded, offline CTF byte/text analysis. Never executes supplied content."""
from __future__ import annotations
import unicodedata, base64, binascii, bz2, codecs, collections, gzip, hashlib, heapq, html, io, itertools, json, lzma, math, re, struct, tarfile, time, urllib.parse, wave, zipfile, zlib
from dataclasses import dataclass
from sample_formats import deterministic_children, email_parts
from tool_advisor import recommendations

MAX_INPUT = 8 * 1024 * 1024
MAX_BLOB = 4 * 1024 * 1024
MAX_TEXT = 16000
MAX_TRANSFORM = 65536
WORD_SET = set('''the of and to in a is that it for on with as was at by be this are or from not but have an they you we can all one has there what so if about when which will would more their who out up do time into your how then them some these could other than been now only over new just after two use first any like our way well make many good most very where know right see come think look people work day want give us hello world secret hidden message flag capture congratulations password key answer cipher crypto encoded decoded encoding decoding encryption decryption plaintext ciphertext challenge success found read text english quick brown fox jumps lazy dog attack dawn meet tonight open door treasure inside file data test sample example correct welcome nice job solved solution computer science security information learn python binary bytes string number letter letters words word sentence find check search next step start end here there nothing something everything never always simple easy hard great little big long short help please thanks thank love name friend life house water fire earth air moon sun star stars red blue green black white orange purple yellow apple banana cat dog bird fish book music school city night morning afternoon evening human happy sad running walk run code coding programming hacker hacking cyber spike cyberspike pico ctf reverse engineering forensics steganography invisible visible decoded compressed archive image sound audio network packet capture magic header payload offset hexadecimal base64 base32 rot thirteen caesar xor morse rail fence real fake true false random important enough really possible because between under above again against before through during without within around across while still every much such both those own same different another small large high low last next once twice zero three four five six seven eight nine ten twelve thirteen twenty hundred today tomorrow yesterday minute second hours hours after before left right north south east west take bring send receive call tell say said find found made keep put get got done did does doing better best believe remember change world place thing things person group team country game play win winner final round competition congratulations successful access granted denied admin user root token session login cookie database hash salt nonce prime math modulo decode decrypt encrypt encode output input result results readable legible language phrase secretmessage correcthorsebatterystaple hunter treasure location coordinates map clue clues goodluck good luck well done ready set go safe safety manual inspect investigate recover recovered hidden flag hiddenflag sampledata testing victory victoryisours knowledge power fruit orange river mountain ocean forest garden flowers sunshine rain snow wind cloud sky beautiful wonderful amazing awesome excellent perfect finished complete puzzle puzzles solve solved solver wizard potato tomato coffee tea milk sugar bread cheese pizza banana elephant monkey lion tiger bear rabbit turtle snake dragon unicorn matrix quantum digital algorithm program systems system server client request response version public private nothingtoseehere thisisasecret'''.split())
COMMON = set('the of and to in is it for on with as was at by be this are from not have you we can that what will would if how your hello world secret hidden message flag password answer challenge correct english quick brown fox jumps lazy dog meet attack dawn'.split())
SIGS = [(b'\x89PNG\r\n\x1a\n','PNG image'),(b'\xff\xd8\xff','JPEG image'),(b'GIF87a','GIF image'),(b'GIF89a','GIF image'),(b'PK\x03\x04','ZIP archive / Office / APK'),(b'PK\x05\x06','ZIP archive'),(b'\x1f\x8b\x08','Gzip'),(b'BZh','Bzip2'),(b'\xfd7zXZ\x00','XZ'),(b'7z\xbc\xaf\x27\x1c','7-Zip'),(b'Rar!\x1a\x07','RAR'),(b'%PDF-','PDF document'),(b'\x7fELF','ELF executable'),(b'MZ','DOS/PE executable'),(b'\xca\xfe\xba\xbe','Java class / Mach-O'),(b'\xd4\xc3\xb2\xa1','PCAP'),(b'\xa1\xb2\xc3\xd4','PCAP'),(b'\x4d\x3c\xb2\xa1','PCAP'),(b'\xa1\xb2\x3c\x4d','PCAP'),(b'\x0a\x0d\x0d\x0a','PCAPNG'),(b'SQLite format 3\x00','SQLite database'),(b'BM','BMP image'),(b'RIFF','RIFF container'),(b'\x00asm','WebAssembly'),(b'OggS','Ogg'),(b'fLaC','FLAC'),(b'\xff\xfe','UTF-16 LE'),(b'\xfe\xff','UTF-16 BE')]
MORSE = dict(zip('.- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. ----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----. .-.-.- --..-- ..--.. -..-. -....-'.split(), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,?/-'))
B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
B91 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,./:;<=>?@[]^_`{|}~\"'
B91_INDEX = {c:i for i,c in enumerate(B91)}

@dataclass(frozen=True)
class Options:
    prefix: str = ''
    mode: str = 'both'
    depth: int = 3
    deep: bool = False
    keys: tuple[str,...] = ()
    max_results: int = 60
    seconds: float = 12.0

    @classmethod
    def parse(cls, raw):
        if not isinstance(raw, dict): raise ValueError('Options must be an object.')
        prefix = raw.get('prefix','')
        if not isinstance(prefix,str) or len(prefix)>100: raise ValueError('Flag prefix must be at most 100 characters.')
        mode = raw.get('mode','both')
        if mode not in ('both','flag','english'): raise ValueError('Invalid search mode.')
        deep = raw.get('deep',False) is True
        keys = raw.get('keys',[])
        if not isinstance(keys,list) or len(keys)>12 or any(not isinstance(k,str) or len(k)>128 for k in keys): raise ValueError('Supply up to 12 keys of at most 128 characters.')
        return cls(prefix,mode,max(1,min(6,int(raw.get('depth',4 if deep else 3)))),deep,tuple(k for k in keys if k),max(10,min(120,int(raw.get('max_results',60)))),25.0 if deep else 12.0)


def identify(b):
    for sig,name in SIGS:
        if b.startswith(sig):
            if sig==b'RIFF' and b[8:12]==b'WAVE': return 'WAV audio'
            return name
    if re.search(rb'(?im)^MIME-Version:|^Content-Type:.*multipart/',b[:8192]) and b'\n' in b[:8192]: return 'MIME email'
    if len(b)>262 and b[257:262]==b'ustar': return 'TAR archive'
    if len(b)>2 and b[0]&15==8 and (b[0]*256+b[1])%31==0: return 'Possible zlib stream'
    if b and (printable(b[:4096])>.95 or (len(b)<=4096 and readable_utf8(b)>.95)): return 'Text / printable data'
    return 'Unknown binary'


def printable(b):
    return sum(c in (9,10,13) or 32<=c<127 for c in b)/max(1,len(b))


def entropy(b):
    if not b: return 0
    return -sum((n/len(b))*math.log2(n/len(b)) for n in collections.Counter(b).values())


def readable_utf8(b):
    try:
        text=b.decode('utf-8')
    except UnicodeError:
        return 0
    return sum(c.isprintable() or c in '\r\n\t' for c in text)/max(1,len(text))


def clue_score(b):
    # Recognize coordinate-shaped clues without asserting a geographic identity.
    try: s=b.decode('utf-8').strip()
    except UnicodeError: return 0
    if re.fullmatch(r"\d{1,2}\s*°\s*\d{1,2}\s*[′']\s*\d{1,2}(?:\.\d+)?\s*[″\"]\s*[NS]\s*[,; ]+\d{1,3}\s*°\s*\d{1,2}\s*[′']\s*\d{1,2}(?:\.\d+)?\s*[″\"]\s*[EW]",s,re.I): return 86
    return 0


def english_score(b):
    # Heuristic, not a language model. Penalize random strings even when printable.
    s=b[:4096].decode('utf-8','replace'); p=printable(b[:4096]); words=re.findall(r'[A-Za-z]+',s.lower())
    if not words: return max(0, 7*p)
    hit=[w for w in words if w in WORD_SET and (len(w)>1 or w in ('a','i'))]
    coverage=sum(map(len,hit))/max(1,sum(map(len,words)))
    letters=sum(c.isascii() and c.isalpha() for c in s)/max(1,len(s))
    common=sum(w in COMMON for w in hit)
    score=17*p+15*letters+44*coverage+min(15,len(hit)*3)+min(9,common*2)
    if len(words)==1 and words[0] not in WORD_SET: score-=16
    if p<.85: score*=p*p
    if len(s)<3: score*=.4
    if re.fullmatch(r'[0-9a-fA-F\s]+',s) and not hit: score-=12
    if sum(c in '{}[]<>|\\~^`' for c in s)/max(1,len(s))>.15: score-=9
    return round(max(0,min(100,score)),1)


def flags(b,opt):
    if opt.mode=='english': return []
    out=[]
    # Full braces preferred, exact case-sensitive prefix. Prefix-only tokens are weaker.
    if opt.prefix:
        p=opt.prefix.encode('utf-8'); pattern=re.escape(p)+(rb'[^\x00-\x1f\x7f{}]{0,300}\}' if p.endswith(b'{') else rb'\{[^\x00-\x1f\x7f{}]{0,300}\}' )
        for m in itertools.islice(re.finditer(pattern,b),30): out.append((m.group().decode('utf-8','replace'),'prefix + closing brace',m.start()))
        if not out:
            if p.endswith(b'{'):
                pattern=re.escape(p)+rb'[^\x00-\x20\x7f{}]{1,150}'
            else: pattern=re.escape(p)+rb'[A-Za-z0-9_{}!@#$%&*+./:=?-]{1,150}'
            for m in itertools.islice(re.finditer(pattern,b),15): out.append((m.group().decode('utf-8','replace'),'prefix match (possibly incomplete)',m.start()))
    else:
        for m in itertools.islice(re.finditer(rb'(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_-]{1,31}\{[\x21-\x7e]{1,200}?\}',b),30):
            out.append((m.group().decode('ascii','replace'),'generic brace pattern',m.start()))
    return out


def bounded_decompress(b, kind):
    if kind=='zlib':
        d=zlib.decompressobj(); r=d.decompress(b,MAX_BLOB+1)
    elif kind=='gzip':
        d=zlib.decompressobj(31); r=d.decompress(b,MAX_BLOB+1)
    elif kind=='raw deflate':
        d=zlib.decompressobj(-15); r=d.decompress(b,MAX_BLOB+1)
    elif kind=='bzip2':
        d=bz2.BZ2Decompressor(); r=d.decompress(b,max_length=MAX_BLOB+1)
    else:
        d=lzma.LZMADecompressor(memlimit=64*1024*1024); r=d.decompress(b,max_length=MAX_BLOB+1)
    if len(r)>MAX_BLOB or not d.eof: raise ValueError('Incomplete stream or expansion limit')
    return r


def unpack_bits(bits,order='msb'):
    out=bytearray(); v=n=0
    for bit in bits:
        if order=='msb': v=(v<<1)|(bit&1)
        else: v|=(bit&1)<<n
        n+=1
        if n==8:
            out.append(v); v=n=0
            if len(out)>=MAX_BLOB: break
    return bytes(out)


def png_extract(b,deep):
    pos=8; chunks=[]; idat=[]; meta=None
    while pos+12<=len(b) and len(chunks)<5000:
        n=int.from_bytes(b[pos:pos+4],'big'); typ=b[pos+4:pos+8]; end=pos+12+n
        if end>len(b): break
        data=b[pos+8:pos+8+n]; chunks.append(typ)
        if typ==b'IHDR' and n==13: meta=struct.unpack('>IIBBBBB',data)
        elif typ==b'tEXt': yield 'PNG tEXt',data.replace(b'\0',b': ',1)
        elif typ==b'zTXt':
            try:
                key,x=data.split(b'\0',1); yield 'PNG zTXt', key+b': '+bounded_decompress(x[1:],'zlib')
            except Exception: pass
        elif typ==b'iTXt':
            try:
                key,x=data.split(b'\0',1); comp=x[0]; lang,trans,txt=x[2:].split(b'\0',2); yield 'PNG iTXt',key+b': '+(bounded_decompress(txt,'zlib') if comp else txt)
            except Exception: pass
        elif typ==b'IDAT': idat.append(data)
        elif typ==b'IEND':
            if end<len(b): yield 'PNG data after IEND',b[end:]
            break
        pos=end
    if not meta or not idat: return
    w,h,depth,color,comp,filt,interlace=meta; channels={0:1,2:3,4:2,6:4,3:1}.get(color,0)
    if depth!=8 or interlace or not channels or not w or not h or w*h*channels>600000: return
    try: raw=bounded_decompress(b''.join(idat),'zlib')
    except Exception: return
    stride=w*channels
    if len(raw)!=(stride+1)*h: return
    pix=bytearray(); prev=bytearray(stride)
    for y in range(h):
        f=raw[y*(stride+1)]; row=bytearray(raw[y*(stride+1)+1:(y+1)*(stride+1)])
        if f>4: return
        if f:
            for i in range(stride):
                a=row[i-channels] if i>=channels else 0; c=prev[i-channels] if i>=channels else 0; up=prev[i]
                if f==1: q=a
                elif f==2: q=up
                elif f==3: q=(a+up)//2
                else:
                    p=a+up-c; pa,pb,pc=abs(p-a),abs(p-up),abs(p-c); q=a if pa<=pb and pa<=pc else up if pb<=pc else c
                row[i]=(row[i]+q)&255
        pix.extend(row); prev=row
    names={1:['gray/index'],2:['gray','alpha'],3:['R','G','B'],4:['R','G','B','A']}[channels]
    planes=[('all',pix)]+[(name,pix[i::channels]) for i,name in enumerate(names)]
    if channels==4: planes.append(('RGB',bytearray(c for i,c in enumerate(pix) if i%4!=3)))
    for name,p in planes:
        for bit in range(2 if deep else 1):
            for order in ('msb','lsb'):
                yield f'PNG {name} bit {bit}, {order}',unpack_bits((v>>bit for v in p),order)


def pcap_extract(b):
    little=b[:4] in (b'\xd4\xc3\xb2\xa1',b'\x4d\x3c\xb2\xa1'); endian='<' if little else '>'
    if len(b)<24: return
    link=struct.unpack_from(endian+'I',b,20)[0]&0xffff
    pos=24; streams=collections.defaultdict(list); count=0
    while pos+16<=len(b) and count<10000:
        _,_,n,_=struct.unpack_from(endian+'IIII',b,pos); pos+=16
        if n>len(b)-pos: break
        p=b[pos:pos+n]; pos+=n; count+=1
        if link==1 and len(p)>=14:
            typ=p[12:14]; p=p[14:]
            if typ==b'\x81\x00' and len(p)>=4: typ=p[2:4]; p=p[4:]
            if typ!=b'\x08\x00': continue
        elif link not in (101,228): continue
        if len(p)<20 or p[0]>>4!=4: continue
        ihl=(p[0]&15)*4; total=int.from_bytes(p[2:4],'big'); proto=p[9]
        if ihl<20 or ihl>len(p) or int.from_bytes(p[6:8],'big')&0x3fff: continue
        src='.'.join(map(str,p[12:16])); dst='.'.join(map(str,p[16:20])); q=p[ihl:total]
        if proto==6 and len(q)>=20:
            off=(q[12]>>4)*4
            if off<20 or off>len(q): continue
            payload=q[off:]; seq=int.from_bytes(q[4:8],'big')
        elif proto==17 and len(q)>=8: payload=q[8:int.from_bytes(q[4:6],'big')]; seq=count
        else: continue
        if payload and len(streams)<150:
            sp,dp=struct.unpack_from('>HH',q); streams[(src,sp,dst,dp,proto)].append((seq,payload))
    for (src,sp,dst,dp,proto),parts in list(streams.items())[:80]:
        # Heuristic, not full TCP reassembly (gaps/overlaps/wrap are not reconstructed).
        seen=set(); payload=[]
        for seq,p in sorted(parts):
            if seq not in seen: payload.append(p); seen.add(seq)
        yield f'PCAP {src}:{sp} → {dst}:{dp} ({"TCP" if proto==6 else "UDP"})',b''.join(payload)[:MAX_BLOB]



def pcapng_extract(b,deadline):
    # Parse section and interface metadata, then translate enhanced packet blocks
    # into bounded synthetic classic PCAP for the existing IP stream parser.
    endian=None; pos=0; interfaces=[]; grouped={}; total=0; count=0; section=0
    while pos+12<=len(b) and count<10000 and time.monotonic()<deadline:
        if b[pos:pos+4]==b'\x0a\x0d\x0d\x0a':
            bom=b[pos+8:pos+12]
            endian='<' if bom==b'\x4d\x3c\x2b\x1a' else '>' if bom==b'\x1a\x2b\x3c\x4d' else None
            interfaces=[]; section+=1
        if endian is None: break
        typ,n=struct.unpack_from(endian+'II',b,pos)
        if n<12 or n%4 or pos+n>len(b) or struct.unpack_from(endian+'I',b,pos+n-4)[0]!=n: break
        body=b[pos+8:pos+n-4]; pos+=n; count+=1
        if typ==1 and len(body)>=8 and len(interfaces)<128: interfaces.append(struct.unpack_from(endian+'H',body)[0])
        if typ==6 and len(body)>=20:
            idx,_,_,cap,_=struct.unpack_from(endian+'IIIII',body)
            if idx>=len(interfaces) or cap>len(body)-20 or total+cap>MAX_BLOB: continue
            pkt=body[20:20+cap]; total+=cap
            link=interfaces[idx]
            if link in (1,101,228): grouped.setdefault((section,idx,link),[]).append(pkt)
            # Raw packet candidates are bounded, useful for non-IP protocols.
            if count<=80: yield f'PCAPNG packet block {count} (link {link})',pkt
    for (section,idx,link),packets in grouped.items():
        header=struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,link)
        stream=header+b''.join(struct.pack('<IIII',0,0,len(p),len(p))+p for p in packets)
        for name,data in pcap_extract(stream): yield f'PCAPNG section {section} interface {idx} '+name[5:],data


def bmp_extract(b):
    # Uncompressed 24/32-bit BMP only; ignore padding, inspect both row orders.
    if len(b)<54:return
    offset=struct.unpack_from('<I',b,10)[0]
    dib,w,h,planes,depth,compression=struct.unpack_from('<IiiHHI',b,14)
    if dib<40 or offset<14+dib or w<=0 or h==0 or planes!=1 or depth not in (24,32) or compression:return
    n=depth//8; stride=(w*n+3)&~3
    if w*abs(h)>500000 or offset+stride*abs(h)>len(b):return
    rows=[b[offset+i*stride:offset+i*stride+w*n] for i in range(abs(h))]
    for order,rs in [('storage',rows),('reverse rows',rows[::-1])]:
        raw=b''.join(rs)
        for name,data in [('all',raw)]+[(x,raw[i::n]) for i,x in enumerate('BGRA'[:n])]:
            for bitorder in ('msb','lsb'):
                yield f'BMP {order} {name} LSB {bitorder}',unpack_bits(data,bitorder)


def jpeg_segments(b):
    pos=2; count=0
    while pos+4<=len(b) and count<100:
        if b[pos]!=255:break
        while pos<len(b) and b[pos]==255:pos+=1
        if pos>=len(b):break
        marker=b[pos];pos+=1;count+=1
        if marker in (0xda,0xd9):break
        if marker==1 or 0xd0<=marker<=0xd7:continue
        if pos+2>len(b):break
        size=int.from_bytes(b[pos:pos+2],'big')
        if size<2 or pos+size>len(b):break
        if marker==0xfe or 0xe0<=marker<=0xef:
            yield f'JPEG metadata marker 0x{marker:02x} at 0x{pos:x}',b[pos+2:pos+size]
        pos+=size


def sqlite_extract(b,deadline):
    # Optional stdlib support. Deserialization never uses filesystem paths.
    try:
        import sqlite3
        db=sqlite3.connect(':memory:')
    except Exception:return
    try:
        if not hasattr(db,'deserialize'):return
        db.deserialize(b)
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        db.set_progress_handler(lambda: int(time.monotonic()>deadline),1000)
        tables=db.execute("SELECT name FROM sqlite_master WHERE type='table' AND sql NOT LIKE 'CREATE VIRTUAL TABLE%' LIMIT 40").fetchall()
        total=0
        for (name,) in tables:
            if time.monotonic()>deadline or total>=MAX_BLOB:break
            try:
                rows=db.execute('SELECT * FROM "'+name.replace('"','""')+'" LIMIT 300')
                for i,row in enumerate(rows):
                    if total>=MAX_BLOB or time.monotonic()>deadline:break
                    for j,v in enumerate(row):
                        r=v if isinstance(v,bytes) else v.encode() if isinstance(v,str) else b''
                        if r and len(r)<=MAX_BLOB-total:
                            total+=len(r); yield f'SQLite {name[:80]} row {i} column {j}',r
            except sqlite3.Error:continue
    except (sqlite3.Error,ValueError):pass
    finally:db.close()


def extra_text(s,opt,level):
    if level>2:return
    normalized=unicodedata.normalize('NFKC',s)
    if normalized!=s:yield 'Unicode NFKC normalization',normalized.encode()
    # Hexdump formats: xxd, hexdump -C, and offset-prefixed byte lists.
    lines=s.splitlines(); chunks=[]; expected=None
    for line in lines[:3000]:
        m=re.fullmatch(r'\s*([0-9a-fA-F]{4,16}):?\s+(.+)',line)
        if not m:break
        off=int(m.group(1),16); field=re.split(r'\s{2,}(?=\S)|\|',m.group(2).strip(),maxsplit=1)[0]
        # hexdump -C uses an extra gap between columns; prefer pipe delimiter.
        if '|' in m.group(2):field=m.group(2).split('|',1)[0]
        field=re.sub(r'\s+','',field)
        if not field or len(field)%2 or not re.fullmatch(r'[0-9a-fA-F]+',field):break
        raw=bytes.fromhex(field)
        if expected is not None and off!=expected:break
        chunks.append(raw);expected=off+len(raw)
    if chunks and len(chunks)==len(lines):yield 'Offset-prefixed hex dump',b''.join(chunks)
    # PEM and wrapped Base64 data, not key cracking or token use.
    for m in itertools.islice(re.finditer(r'-----BEGIN ([A-Z0-9 ]{1,50})-----\s*(.*?)\s*-----END \1-----',s,re.S),12):
        try:yield f'PEM body {m.group(1)}',base64.b64decode(re.sub(r'\s+','',m.group(2)),validate=True)
        except ValueError:pass
    for m in itertools.islice(re.finditer(r'data:[^,\s]{0,150};base64,([A-Za-z0-9+/]+={0,2})',s),20):
        try:yield 'Base64 data URI',base64.b64decode(m.group(1),validate=True)
        except ValueError:pass
    # Python/JavaScript-style byte literal lists, parsed without execution.
    if re.fullmatch(r'\s*\[?\s*(?:0x[0-9a-fA-F]{1,2}\s*[,;\s]+)+0x[0-9a-fA-F]{1,2}\s*[,;]?\s*\]?\s*',s):
        yield 'Hex literal byte array',bytes(int(x,16) for x in re.findall(r'0x[0-9a-fA-F]{1,2}',s))
    if 2<=len(lines)<=300 and sum(x.lstrip().startswith('{') for x in lines)>=2:
        for i,line in enumerate(lines):
            if not line.lstrip().startswith('{'):continue
            try:
                obj=json.loads(line)
                if isinstance(obj,dict):yield f'JSON Lines record {i+1}',line.encode()
            except (ValueError,RecursionError):pass
    # Decimal integer may be stored in either endian order.
    if re.fullmatch(r'[0-9]{2,4096}',s):
        v=int(s); yield 'Decimal integer to little-endian bytes',v.to_bytes((v.bit_length()+7)//8,'little')
    if re.fullmatch(r'0[xX][0-9a-fA-F]{2,8192}',s):
        v=int(s,16); yield 'Hex integer to little-endian bytes',v.to_bytes((v.bit_length()+7)//8,'little')
    # Acrostics and word boundaries: candidates, not evidence of intentional hiding.
    if 4<=len(lines)<=300 and all(line.strip() for line in lines):
        yield 'Acrostic: first character of each line',''.join(x.strip()[0] for x in lines).encode()
        yield 'Telestich: last character of each line',''.join(x.strip()[-1] for x in lines).encode()

def file_transforms(b,opt,deadline):
    kind=identify(b)
    if kind=='MIME email': yield from email_parts(b)
    if kind in ('Gzip','Bzip2','XZ','Possible zlib stream'):
        try: yield f'Decompress {kind}',bounded_decompress(b,{'Gzip':'gzip','Bzip2':'bzip2','XZ':'lzma','Possible zlib stream':'zlib'}[kind])
        except Exception: pass
    if kind.startswith('ZIP'):
        try:
            with zipfile.ZipFile(io.BytesIO(b)) as z:
                total=0
                for info in z.infolist()[:100]:
                    if time.monotonic()>deadline or total>=MAX_BLOB: break
                    if info.is_dir() or info.file_size>MAX_BLOB-total: continue
                    keys=[None]+[k.encode() for k in opt.keys] if info.flag_bits&1 else [None]
                    for key in keys:
                        try:
                            with z.open(info,pwd=key) as f: r=f.read(MAX_BLOB-total+1)
                            if len(r)<=MAX_BLOB-total: total+=len(r); yield f'ZIP member: {info.filename[:180]}',r
                            break
                        except Exception: continue
        except Exception: pass
    if kind=='TAR archive':
        try:
            with tarfile.open(fileobj=io.BytesIO(b),mode='r:') as t:
                total=0
                for info in itertools.islice(t,100):
                    if time.monotonic()>deadline or total>=MAX_BLOB: break
                    if info.isfile() and info.size<=MAX_BLOB-total:
                        f=t.extractfile(info)
                        if f:
                            r=f.read(MAX_BLOB-total+1)
                            if len(r)<=MAX_BLOB-total: total+=len(r); yield f'TAR member: {info.name[:180]}',r
        except Exception: pass
    if kind=='PNG image': yield from png_extract(b,opt.deep)
    if kind=='JPEG image':
        # Last EOI is a heuristic; report potential appended bytes after first plausible EOI.
        pos=b.rfind(b'\xff\xd9')
        if pos>=0 and pos+2<len(b): yield 'JPEG data after EOI',b[pos+2:]
    if kind=='WAV audio':
        try:
            with wave.open(io.BytesIO(b)) as w:
                channels=w.getnchannels(); width=w.getsampwidth(); raw=w.readframes(min(w.getnframes(),300000))
                if 1<=width<=4 and 1<=channels<=8:
                    for label,plane in [('all samples',raw[::width])]+[(f'channel {i+1}',raw[i*width::width*channels]) for i in range(channels)]:
                        for order in ('msb','lsb'): yield f'WAV {label} LSB {order}',unpack_bits(plane,order)
        except Exception: pass
    if kind=='PCAP': yield from pcap_extract(b)
    if kind=='PCAPNG':
        yield from pcapng_extract(b,deadline)
    if b.startswith(b'BM'):
        yield from bmp_extract(b)
    if b.startswith(b'\xff\xd8\xff'):
        yield from jpeg_segments(b)
    if kind=='SQLite database':
        yield from sqlite_extract(b,deadline)

    if kind=='PDF document':
        for i,m in enumerate(itertools.islice(re.finditer(rb'stream\r?\n(.*?)\r?\nendstream',b,re.S),100)):
            raw=m.group(1)
            try: yield f'PDF stream {i} Flate',bounded_decompress(raw,'zlib')
            except Exception: yield f'PDF stream {i} raw',raw
    if len(b)>=4 and (kind!='Text / printable data' or opt.deep):
        for sig,name in SIGS:
            if len(sig)<4: continue
            for m in itertools.islice(re.finditer(re.escape(sig),b),8):
                if m.start()>0 and len(b)-m.start()<=MAX_BLOB: yield f'Carve {name} at 0x{m.start():x}',b[m.start():]
    if printable(b[:4096])<.9 or b'\x00' in b[:4096]:
        for name,pat in [('ASCII',rb'[\x20-\x7e]{4,}'),('UTF-16 LE',rb'(?:[\x20-\x7e]\x00){4,}'),('UTF-16 BE',rb'(?:\x00[\x20-\x7e]){4,}')]:
            matches=[]; size=0
            for m in itertools.islice(re.finditer(pat,b),3000):
                s=m.group(); s=s.replace(b'\x00',b'') if name!='ASCII' else s
                if size+len(s)>MAX_BLOB: break
                matches.append(s); size+=len(s)
                if len(s)<=MAX_TRANSFORM and len(matches)<=80 and (len(s)>=8 or opt.prefix.encode() in s and opt.prefix): yield f'{name} string at 0x{m.start():x}',s
            if matches: yield f'{name} strings',b'\n'.join(matches)
    for enc in ('utf-16-le','utf-16-be','utf-32-le','utf-32-be'):
        if len(b)<=MAX_TRANSFORM and b'\x00' in b[:100]:
            try:
                r=b.decode(enc).encode();
                if printable(r[:4096])>.8: yield f'Decode {enc}',r
            except UnicodeError: pass


def rot(s,n):
    return ''.join(chr((ord(c)-a+n)%26+a) if (a:=65 if 'A'<=c<='Z' else 97 if 'a'<=c<='z' else 0) else c for c in s)


def rail_decode(s,n):
    pattern=list(range(n))+list(range(n-2,0,-1)); rails=[pattern[i%len(pattern)] for i in range(len(s))]
    counts=collections.Counter(rails); start=0; it=[]
    for i in range(n): it.append(iter(s[start:start+counts[i]])); start+=counts[i]
    return ''.join(next(it[i]) for i in rails)


def column_decode(s,n):
    rows=(len(s)+n-1)//n; extra=len(s)%n; start=0; cols=[]
    for i in range(n):
        length=rows if not extra or i<extra else rows-1
        cols.append(s[start:start+length]); start+=length
    return ''.join(col[j] for j in range(rows) for col in cols if j<len(col))


def vigenere(s,key,sign=-1):
    k=[ord(c.lower())-97 for c in key if c.isascii() and c.isalpha()]; i=0; out=[]
    if not k: return s
    for c in s:
        if 'A'<=c<='Z' or 'a'<=c<='z':
            a=65 if c.isupper() else 97; out.append(chr((ord(c)-a+sign*k[i%len(k)])%26+a)); i+=1
        else: out.append(c)
    return ''.join(out)


def text_transforms(b,opt,level):
    if len(b)>MAX_TRANSFORM: return
    try: s=b.decode('utf-8').strip('\ufeff\r\n\t ')
    except UnicodeError: return
    if not s: return
    zw=''.join(c for c in s if c in '\u200b\u200c\u200d\u2060\ufeff')
    if zw:
        yield 'Remove zero-width characters',''.join(c for c in s if c not in '\u200b\u200c\u200d\u2060\ufeff').encode()
        if len(set(zw))==2 and len(zw)>=8:
            a,c=sorted(set(zw))
            for zero in (a,c):
                for order in ('msb','lsb'):
                    yield f'Zero-width bits (zero U+{ord(zero):04X}, {order})',unpack_bits((int(x!=zero) for x in zw),order)
    if readable_utf8(b)<.80 and '\x00' not in s: return
    compact=re.sub(r'\s+','',s); n=len(compact)
    def emit(label,fn):
        try:
            r=fn(); r=r.encode() if isinstance(r,str) else r
            if r: return (label,r)
        except (ValueError,TypeError,OverflowError,UnicodeError,binascii.Error): pass
    if n>=2:
        # Full-string decoders; accept unpadded forms where the format permits it.
        for name,alphabet,mod,fn in [
          ('Base64',r'[A-Za-z0-9+/]+={0,2}',4,lambda x:base64.b64decode(x,validate=True)),
          ('Base64 URL-safe',r'[A-Za-z0-9_-]+={0,2}',4,lambda x:base64.b64decode(x,altchars=b'-_',validate=True)),
          ('Base32',r'[A-Z2-7]+={0,6}',8,lambda x:base64.b32decode(x,casefold=True)),
          ('Base32hex',r'[0-9A-V]+={0,6}',8,base64.b32hexdecode)]:
            v=compact.upper() if name.startswith('Base32') else compact
            if re.fullmatch(alphabet,v):
                result=emit(name,lambda:fn(v+'='*(-len(v)%mod)))
                if result: yield result
        h=re.sub(r'(?i)0x|\\x|[\s,:-]','',s)
        if len(h)>=2 and len(h)%2==0 and re.fullmatch(r'[0-9A-Fa-f]+',h): yield 'Hexadecimal',bytes.fromhex(h)
        if n>=4 and re.fullmatch(r'[!-u]+',compact) or compact.startswith('<~') and compact.endswith('~>'):
            result=emit('Ascii85',lambda:base64.a85decode(compact,adobe=compact.startswith('<~')))
            if result: yield result
        if n>=4 and compact.isascii():
            result=emit('Base85 (RFC 1924 alphabet)',lambda:base64.b85decode(compact))
            if result: yield result
        if 3<=n<=4096 and all(c in B58 for c in compact):
            val=0
            for c in compact: val=val*58+B58.index(c)
            yield 'Base58 (Bitcoin alphabet)',b'\0'*(len(compact)-len(compact.lstrip('1')))+val.to_bytes((val.bit_length()+7)//8,'big')
        if 4<=n<=8192 and all(c in B91_INDEX for c in compact):
            v=-1; acc=nb=0; out=bytearray()
            for ch in compact:
                x=B91_INDEX[ch]
                if v<0: v=x
                else:
                    v+=x*91; acc|=v<<nb; nb+=13 if (v&8191)>88 else 14
                    while nb>=8: out.append(acc&255); acc>>=8; nb-=8
                    v=-1
            if v>=0: out.append((acc|v<<nb)&255)
            if out: yield 'basE91',bytes(out)
        if opt.deep and 4<=n<=1024 and compact.isascii() and compact.isalnum():
            for alphabet in ('0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz','0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ'):
                v=0
                for ch in compact: v=v*62+alphabet.index(ch)
                yield 'Base62 (alphabet '+alphabet[:13]+'…)',v.to_bytes((v.bit_length()+7)//8,'big')
        bits=re.sub(r'(?i)0b|[\s,;:_-]','',s)
        if len(bits)>=7 and re.fullmatch('[01]+',bits):
            for width in (8,7):
                if len(bits)%width==0: yield f'Binary ({width}-bit)',bytes(int(bits[i:i+width],2) for i in range(0,len(bits),width))
            if len(bits)%8==0: yield 'Binary (reversed bits per byte)',bytes(int(bits[i:i+8][::-1],2) for i in range(0,len(bits),8))
        tokens=re.split(r'[\s,;:\[\]()]+',s.strip('[]() '))
        if len(tokens)>=2 and all(re.fullmatch(r'(?:0[oO]|0[xX]|0[bB])?[0-9A-Fa-f]+',x) and len(x)<=10 for x in tokens):
            for radix,name in ((10,'Decimal'),(8,'Octal'),(16,'Hex'),(2,'Binary'),(0,'Prefixed integers')):
                try:
                    vals=[int(x,radix) for x in tokens]
                    if all(0<=x<256 for x in vals): yield f'{name} byte values',bytes(vals)
                    if radix==10 and all(1<=x<=26 for x in vals): yield 'A1Z26',bytes(x+64 for x in vals)
                    if radix==10 and all(0<=x<=0x10ffff and not 0xd800<=x<=0xdfff for x in vals): yield 'Decimal Unicode codepoints',''.join(map(chr,vals)).encode()
                except ValueError: pass
        if re.fullmatch(r'[0-9]+',compact) and n<=4096:
            v=int(compact); yield 'Decimal integer to big-endian bytes',v.to_bytes((v.bit_length()+7)//8,'big')
        if '%' in s:
            yield 'URL percent decode',urllib.parse.unquote_to_bytes(s)
            yield 'URL form decode (+ as space)',urllib.parse.unquote_to_bytes(s.replace('+',' '))
        if '&' in s: yield 'HTML entities',html.unescape(s).encode()
        if re.search(r'\\(?:[uxU][0-9a-fA-F]|[nrt])',s):
            r=emit('Backslash escapes',lambda:codecs.decode(s.encode('ascii'),'unicode_escape'))
            if r: yield r
        if re.search(r'=[A-Fa-f0-9]{2}|=\r?\n',s):
            import quopri
            yield 'Quoted-printable',quopri.decodestring(b)
        if re.fullmatch(r'[.\-/\s]+',s):
            words=re.split(r'\s*/\s*| {2,}|\n',s); yield 'Morse code',' '.join(''.join(MORSE.get(c,'?') for c in w.split()) for w in words).encode()
        if n>=5 and n%5==0 and re.fullmatch(r'[aAbB01]+',compact):
            for inv in (False,True):
                bits=''.join('1' if (c.lower() in 'b1')!=inv else '0' for c in compact)
                vals=[int(bits[i:i+5],2) for i in range(0,n,5)]
                for alphabet in ('ABCDEFGHIJKLMNOPQRSTUVWXYZ','ABCDEFGHIKLMNOPQRSTUWXYZ'):
                    if all(v<len(alphabet) for v in vals): yield f'Bacon {len(alphabet)}-letter{" inverted" if inv else ""}', ''.join(alphabet[v] for v in vals).encode()
        if s.startswith('{') or s.startswith('[') or s.startswith('"'):
            try:
                obj=json.loads(s)
                if isinstance(obj,str): yield 'JSON string',obj.encode()
                if isinstance(obj,list) and all(type(x)==int and 0<=x<=255 for x in obj): yield 'JSON byte array',bytes(obj)
                if isinstance(obj,(dict,list)):
                    queue=[('$',obj,0)]; visited=0
                    while queue and visited<160:
                        path,v,depth=queue.pop(0); visited+=1
                        if isinstance(v,str): yield f'JSON field {path[:100]}',v.encode()
                        elif isinstance(v,list) and v and all(type(x)==int and 0<=x<=255 for x in v): yield f'JSON byte array {path[:100]}',bytes(v)
                        elif depth<8 and isinstance(v,(dict,list)):
                            pairs=v.items() if isinstance(v,dict) else enumerate(v)
                            queue.extend((f'{path}.{k}',x,depth+1) for k,x in itertools.islice(pairs,40))
            except (ValueError,RecursionError): pass
        if len(s)<8192:
            # JWT components: decode only, do not claim signature verification.
            if re.fullmatch(r'[\w-]+\.[\w-]+\.[\w-]*',s,flags=re.ASCII):
                for i,x in enumerate(s.split('.')[:2]):
                    r=emit(f'JWT {("header","payload")[i]} (unverified)',lambda:base64.urlsafe_b64decode(x+'='*(-len(x)%4)))
                    if r: yield r
    yield from extra_text(s,opt,level)
    # Embedded text tokens from larger printable documents; bounded to avoid explosion.
    if level<2 and len(s)>20 and re.search(r'\s|[:=]',s):
        for m in itertools.islice(re.finditer(r'(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/])',s),24):
            token=m.group()
            if len(token)%4==1: continue
            r=emit(f'Embedded Base64 token at char {m.start()}',lambda:base64.b64decode(token+'='*(-len(token)%4),validate=True))
            if r: yield r
        for m in itertools.islice(re.finditer(r'(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){8,}(?![0-9a-fA-F])',s),24):
            yield f'Embedded hex at char {m.start()}',bytes.fromhex(m.group())
    if len(s)<=8192:
        yield 'Reverse characters',s[::-1].encode()
        if re.search(r'[0-9]',s):
            yield 'ROT5 digits',s.translate(str.maketrans('0123456789','5678901234')).encode()
            yield 'ROT18 (ROT13 letters + ROT5 digits)',rot(s,13).translate(str.maketrans('0123456789','5678901234')).encode()
        if len(s.splitlines())>1: yield 'Reverse line order','\n'.join(s.splitlines()[::-1]).encode()
        if re.search('[a-zA-Z]',s):
            for shift in range(1,26): yield f'Caesar shift +{shift}'+(' (ROT13)' if shift==13 else ''),rot(s,shift).encode()
            yield 'Atbash',s.translate(str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz','ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba')).encode()
            yield 'ROT47',''.join(chr(33+(ord(c)-33+47)%94) if 33<=ord(c)<=126 else c for c in s).encode()
            for key in opt.keys:
                if key.isascii() and key.isalpha(): yield f'Vigenère decrypt (key {key!r})',vigenere(s,key).encode()
            for n in range(2,min(len(s),21 if opt.deep else 9)):
                yield f'Rail fence ({n} rails)',rail_decode(s,n).encode()
                yield f'Columnar untranspose ({n} columns, natural order)',column_decode(s,n).encode()
            if opt.deep and level<=1 and len(s)<=1024:
                for a in (3,5,7,9,11,15,17,19,21,23,25):
                    inv=pow(a,-1,26)
                    for k in range(26):
                        table=str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',''.join(chr(65+inv*(i-k)%26) for i in range(26))+''.join(chr(97+inv*(i-k)%26) for i in range(26)))
                        yield f'Affine decrypt (a={a}, b={k})',s.translate(table).encode()
        rows=['qwertyuiop','asdfghjkl','zxcvbnm']
        for d in (-1,1):
            table={}
            for row in rows:
                for i,c in enumerate(row):
                    if 0<=i+d<len(row): table[ord(c)]=row[i+d]; table[ord(c.upper())]=row[i+d].upper()
            yield f'QWERTY horizontal shift {d:+}',s.translate(table).encode()


def byte_transforms(b,opt,level):
    if len(b)<=MAX_TRANSFORM:
        yield 'Reverse bytes',b[::-1]
        if level<=1:
            # Byte arithmetic common in simple crackmes; bounded to short inputs.
            if len(b)<=4096:
                for k in range(1,256):
                    if not opt.deep and k not in (1,2,3,4,5,7,8,13,16,32,64,128,255,254,253,252,251,249,248,243,240,224,192): continue
                    yield f'Byte addition +{k} modulo 256',b.translate(bytes((x+k)&255 for x in range(256)))
            for w in (2,4,8):
                if len(b)>=w and len(b)%w==0: yield f'Reverse bytes within {w}-byte words',b''.join(b[i:i+w][::-1] for i in range(0,len(b),w))
        yield 'Swap nibbles',bytes(((x&15)<<4)|(x>>4) for x in b)
        yield 'Reverse bits in each byte',b.translate(BIT_REVERSE)
        if len(b)>2:
            yield 'Even-indexed bytes',b[::2]; yield 'Odd-indexed bytes',b[1::2]
        if opt.deep and level<=1:
            for n in range(1,8): yield f'Rotate each byte left {n}',bytes(((x<<n)|(x>>(8-n)))&255 for x in b)
            try: yield 'Raw DEFLATE',bounded_decompress(b,'raw deflate')
            except Exception: pass
    if len(b)<= (16384 if opt.deep else 4096):
        for k,table in enumerate(XOR_TABLES):
            if k: yield f'Single-byte XOR 0x{k:02x}',b.translate(table)
    elif opt.prefix and opt.mode!='english':
        # Scan the XOR-invariant adjacent-byte signature of the requested prefix.
        p=opt.prefix.encode()
        if len(p)>=4:
            sig=bytes(a^c for a,c in zip(p,p[1:])); diff=bytes(a^c for a,c in zip(b,b[1:])); found=set()
            for m in itertools.islice(re.finditer(re.escape(sig),diff),30):
                k=b[m.start()]^p[0]
                if k and k not in found:
                    found.add(k); yield f'Single-byte XOR 0x{k:02x} (prefix guided)',b.translate(XOR_TABLES[k])
    for key in opt.keys:
        keys=[(key,key.encode())]
        try:
            h=key.removeprefix('0x'); keys.append((key+' (hex)',bytes.fromhex(h)))
        except ValueError: pass
        if len(b)<=MAX_TRANSFORM:
            for label,k in keys:
                if k: yield f'Repeating XOR key {label!r}',bytes(x^k[i%len(k)] for i,x in enumerate(b))
    if opt.deep and opt.prefix and opt.mode!='english' and 4<=len(b)<=4096 and level<=1:
        p=opt.prefix.encode()
        # Crib at byte zero only: do not claim a recovered key is correct without independent evidence.
        if len(p)<=len(b):
            crib=bytes(x^y for x,y in zip(b,p))
            for n in range(2,min(12,len(crib)-1)+1):
                k=crib[:n]
                if all(x==k[i%n] for i,x in enumerate(crib)):
                    yield f'Prefix-guided repeating XOR (key hex {k.hex()}; assumed offset 0)',bytes(x^k[i%n] for i,x in enumerate(b))

XOR_TABLES=[bytes(i^k for i in range(256)) for k in range(256)]
BIT_REVERSE=bytes(int(f'{i:08b}'[::-1],2) for i in range(256))


def structural(b):
    kind=identify(b)
    if kind not in ('Unknown binary','Text / printable data','Possible zlib stream'): return 85
    if kind=='Possible zlib stream': return 60
    if kind=='Unknown binary': return 0
    s=b[:2048].strip(); n=len(s)
    if re.fullmatch(rb'[A-Za-z][A-Za-z0-9_-]{1,31}\{[^\x00-\x20{}]{1,300}\}',s): return 48
    if n>=8 and (re.fullmatch(rb'[A-Fa-f0-9\s]+',s) or re.fullmatch(rb'[A-Za-z0-9+/=_-]+',s) or re.fullmatch(rb'[.\-/\s]+',s)): return 30 if n%4==0 or s.endswith(b'=') else 18
    if b'%' in s or b'\\x' in s: return 25
    return 0


def preview(b):
    s=b[:MAX_TEXT].decode('utf-8','replace')
    # Render control chars visibly without changing the retained/downloadable bytes.
    if printable(b[:4096])<.80 and readable_utf8(b)<.90:
        return ''.join(chr(c) if c in (9,10,13) or 32<=c<127 else f'\\x{c:02x}' for c in b[:4000])
    return s


def analyze(data:bytes, opt:Options, filename='text'):
    if not data: raise ValueError('Input is empty.')
    if len(data)>MAX_INPUT: raise ValueError('Input exceeds the 8 MiB limit.')
    start=time.monotonic(); deadline=start+opt.seconds; cap=22000 if opt.deep else 8000; beam=24 if opt.deep else 12
    seen=set(); pre_seen=set(); queued_pre=set(); top=[]; hits={}; attempted=collections.Counter(); skipped=collections.Counter(); serial=0; evaluated=0; stopped=None
    # Cap retained search-state bytes independently of expansion size.
    def evaluate(b,path,front,force=False):
        nonlocal serial,evaluated
        if not b or (len(b)>MAX_BLOB and not force): skipped['empty / oversized output']+=1; return
        digest=hashlib.sha256(b).digest()
        if digest in seen:
            skipped['duplicate output']+=1
            # Structured lane may have observed this output before general search.
            if front is not None and digest in pre_seen and digest not in queued_pre:
                queued_pre.add(digest)
                es=english_score(b); st=structural(b); bonus=60 if flags(b,opt) else 0
                priority=max(es,st,clue_score(b))+bonus*.5+55
                fi=(priority,serial,b,path)
                if len(front)<beam: heapq.heappush(front,fi)
                elif fi[:2]>front[0][:2]: heapq.heapreplace(front,fi)
            return
        seen.add(digest); evaluated+=1; serial+=1
        f=flags(b,opt); es=english_score(b); st=structural(b); kind=identify(b)
        for value,match,offset in f:
            strength=3 if match=='prefix + closing brace' else 2 if match=='generic brace pattern' else 1
            old=hits.get(value)
            exact=b.strip()==value.encode('utf-8')
            last=path[-1] if path else ''
            if exact and last.startswith('ECDSA repeated-r;'):
                evidence=4; basis='Authenticated plaintext (GCM tag and public key verified)'
            elif exact and last.startswith(('Chef stack output','ZIP member:','TAR member:')):
                evidence=3; basis='Exact structured output'
            elif exact and last.startswith('Prefix-guided repeating XOR'):
                evidence=2; basis='Exact candidate; repeating-key crib assumption'
            elif exact and not path:
                evidence=2; basis='Exact input token'
            else:
                evidence=0; basis='Heuristic pattern match'
            record={'value':value,'match':match,'offset':offset,'path':path,'english_score':es,'strength':strength,'evidence_rank':evidence,'evidence':basis}
            if old is None or (strength,evidence,es,-len(path))>(old['strength'],old.get('evidence_rank',0),old['english_score'],-len(old['path'])):
                if len(hits)<400 or old is not None: hits[value]=record
        # Complete explicit matches are not verified flags. Generic matches are weaker.
        bonus=max((140 if m=='prefix + closing brace' else 80 if m=='generic brace pattern' else 45 for _,m,_ in f),default=0)
        if opt.mode=='flag': rank=bonus+es*.35
        else: rank=bonus+max(es,clue_score(b))
        item=(rank,-len(path),serial,b if len(b)<=MAX_TRANSFORM else b[:MAX_TEXT],path,es,f,kind,len(b),hashlib.sha256(b).hexdigest())
        if len(top)<opt.max_results: heapq.heappush(top,item)
        elif item[:3]>top[0][:3]: heapq.heapreplace(top,item)
        # For expansion, prioritize recognizable binary, good text and actual flag evidence.
        # Short base encodings get structural credit even if no dictionary words are present.
        if front is not None and (len(b)<=MAX_BLOB or force):
            priority=max(es,st,clue_score(b))+min(bonus,60)*.5
            if path and path[-1].startswith(('Base64','Base32','basE91','Hexadecimal','Binary (','Decimal byte','Octal byte','A1Z26','URL ','HTML entities','Backslash escapes','Morse','Bacon','JSON ','Decompress ','ZIP member','TAR member','PNG tEXt','PNG zTXt','PNG iTXt','PDF stream','Carve ','Embedded Base64','Embedded hex','Offset-prefixed','Base64 data URI','PEM body','Hex literal','SQLite ','PCAPNG ','JPEG metadata','BMP ')) and (st>=18 or es>=35):
                priority+=55
            fi=(priority,serial,b,path)
            if len(front)<beam: heapq.heappush(front,fi)
            elif fi[:2]>front[0][:2]: heapq.heapreplace(front,fi)
    current=[]; evaluate(data,[],current,True)
    # Deterministic format traversal must not compete with thousands of cipher guesses.
    # Keep a bounded, separate queue; depth and global time limits still apply.
    queue=collections.deque([(data,[])])
    visited=set(); structured=[]; inferred=set(); total_bytes=0
    while queue and len(visited)<180 and time.monotonic()<deadline and evaluated<cap:
        blob,path=queue.popleft(); digest=hashlib.sha256(blob).digest()
        if digest in visited or len(path)>=opt.depth: continue
        visited.add(digest); total_bytes+=len(blob)
        if total_bytes>MAX_INPUT*4: break
        prefixes=[(opt.prefix if opt.prefix.endswith('{') else opt.prefix+'{').encode()] if opt.prefix and opt.mode!='english' else []
        if not prefixes and opt.mode!='english': prefixes=sorted(inferred)[:8]
        for label,out in deterministic_children(blob,prefixes):
            if time.monotonic()>deadline or evaluated>=cap: break
            if not out or len(out)>MAX_BLOB: continue
            route=path+[label]; attempted[label.split(':')[0]]+=1
            evaluate(out,route,None)
            if not opt.prefix and opt.mode!='english' and label.startswith(('Chef stack','ECDSA repeated','ZIP member')):
                match=re.fullmatch(rb'([A-Za-z][A-Za-z0-9_-]{2,31}\{)[A-Za-z0-9_!@#$%&*+./:=?-]{1,200}\}\s*',out)
                if match: inferred.add(match[1])
            if len(queue)<180: queue.append((out,route))
            if label=='Hexadecimal' and len(out)<=4096: structured.append((out,route))
    # Revisit early hex leaves when a reliable-looking sibling revealed the flag format.
    if not opt.prefix and opt.mode!='english' and inferred:
        for blob,path in structured[:64]:
            if len(path)>=opt.depth or time.monotonic()>deadline: break
            for label,out in deterministic_children(blob,sorted(inferred)[:8]):
                if label.startswith('Prefix-guided repeating XOR'):
                    attempted['Inferred-prefix repeating XOR']+=1
                    evaluate(out,path+[label+' (prefix inferred from sibling artifact)'],None)
    pre_seen.update(seen); pre_seen.discard(hashlib.sha256(data).digest())
    for depth in range(opt.depth):
        nxt=[]
        for _,_,b,path in sorted(current,reverse=True):
            if time.monotonic()>deadline or evaluated>=cap: break
            # Reserve file extraction priority before classical variants.
            generators=(file_transforms(b,opt,deadline),text_transforms(b,opt,depth),byte_transforms(b,opt,depth))
            for gen in generators:
                try:
                    for label,r in gen:
                        if time.monotonic()>deadline or evaluated>=cap: break
                        attempted[label.split(' (')[0].split(' at 0x')[0].split(':')[0].split(' 0x')[0].split(' +')[0]]+=1
                        # Keep all directly generated outputs eligible for ranking; only beam survivors expand.
                        evaluate(r,path+[label],nxt)
                except (ValueError,OverflowError,UnicodeError,MemoryError,struct.error,RecursionError): skipped['malformed transform']+=1
                if time.monotonic()>deadline or evaluated>=cap: break
        if time.monotonic()>deadline: stopped='Time budget reached'; break
        if evaluated>=cap: stopped='Unique candidate budget reached'; break
        if not nxt: break
        current=nxt
    results=[]
    for rank,_,idx,b,path,es,f,kind,full_size,digest_hex in sorted(top,reverse=True):
        results.append({'id':idx,'path':path,'english_score':es,'clue_score':clue_score(b),'rank':round(rank,1),'flags':[{'value':v,'match':m,'offset':o} for v,m,o in f], 'type':kind,'size':full_size,'preview':preview(b),'truncated':full_size>MAX_TEXT or (printable(b[:4096])<.8 and readable_utf8(b)<.9 and full_size>4000),'data_base64':base64.b64encode(b).decode() if full_size<=MAX_TRANSFORM else None,'sha256':digest_hex})
    h=sorted(hits.values(),key=lambda x:(x['strength'],x.get('evidence_rank',0),x['english_score'],-len(x['path'])),reverse=True)
    kind=identify(data); hints=[]; stripped=data.strip()
    if clue_score(data): hints.append('Coordinate-shaped Unicode text detected: verify coordinate ranges and interpret with the OSINT wiki.')
    if b'GET /api/export/sealed' in data[:8192] or (kind.startswith('ZIP') and b'auditor.key' in data): hints.append('Archive or note may contain client credentials. Keep exported reports private; this tool does not contact the service.')
    if kind=='MIME email': hints.append('MIME parts are decoded without rendering active HTML; inspect attachments and trailing bytes.')
    if b'PRIVATE KEY-----' in data[:4096] or b'GET /api/export/sealed' in data[:8192]: hints.append('Certificate/private-key or service instructions detected. Keep credentials private; remote mTLS responses cannot be recovered offline.')
    if kind=='PCAPNG': hints.append('PCAPNG parser extracts selected packet bytes and supported IP streams only; use Wireshark for protocol-specific decoding.')
    if kind=='SQLite database': hints.append('SQLite extraction is read-only and bounded; WAL, deleted records and unsupported browser builds need a dedicated tool.')
    if kind=='Unknown binary': hints.append('Unknown bytes: inspect the hex header, entropy, carved signatures and extracted strings. High entropy alone is not proof of encryption.')
    if re.fullmatch(rb'[a-fA-F0-9]+',stripped) and len(stripped) in (32,40,64,96,128): hints.append('Hex length also matches a common hash digest. Hashes are not reversible encodings; identify the algorithm and any challenge-provided candidate space.')
    if kind in ('7-Zip','RAR','ELF executable','DOS/PE executable'): hints.append('This format has limited automated parsing here. See the wiki for a dedicated offline tool.')
    if len(data)>MAX_TRANSFORM: hints.append('Large inputs receive file-oriented extraction; expensive text and byte transforms are limited to smaller artifacts.')
    if opt.mode=='english': hints.append('English scoring is heuristic and uses a small embedded word list; technical prose and unusual words may rank lower.')
    if not h and opt.mode!='english': hints.append('No matching flag was observed within the search budget. This is not proof that the input contains no flag.')
    if stopped: hints.append(stopped+'; try a different depth, a known key, or a smaller extracted candidate.')
    return {'filename':filename,'recommended_tools':recommendations(kind,filename,data),'file':{'type':kind,'size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'md5':hashlib.md5(data,usedforsecurity=False).hexdigest(),'entropy':round(entropy(data),3),'printable_percent':round(printable(data)*100,1),'hex_header':' '.join(f'{c:02x}' for c in data[:96])},'flags':h,'results':results,'stats':{'evaluated':evaluated,'attempted':sum(attempted.values()),'methods':dict(attempted.most_common(100)),'skipped':dict(skipped),'seconds':round(time.monotonic()-start,2),'depth_limit':opt.depth,'beam_width':beam,'stop_reason':stopped or 'Search completed within configured limits'},'hints':hints,'options':{'prefix':opt.prefix,'mode':opt.mode,'depth':opt.depth,'deep':opt.deep}}
