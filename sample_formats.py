"""Bounded offline interpreters for structured CTF artifacts. No network or execution.
AES below is a reference implementation for small challenge records, not production crypto.
"""
import email, email.policy, hashlib, hmac, io, itertools, json, re, time, zipfile

LIMIT=4*1024*1024

def email_parts(b):
    if not re.search(rb'(?im)^MIME-Version:|^Content-Type:.*(?:multipart/|message/)', b[:8192]): return
    if not re.search(rb'\r?\n\r?\n',b[:16384]): return
    try: m=email.message_from_bytes(b,policy=email.policy.default)
    except (ValueError,TypeError,RecursionError): return
    if not m.is_multipart() and not m.get('Content-Transfer-Encoding'): return
    total=0
    for i,p in enumerate(itertools.islice(m.walk(),100)):
        if p.is_multipart(): continue
        try: d=p.get_payload(decode=True)
        except (ValueError,TypeError): continue
        if not d or total+len(d)>LIMIT: continue
        total+=len(d)
        name=str(p.get_filename() or p.get_content_type())[:160]
        yield f'MIME part {i}: {name}',d

def chef_output(b):
    # Strictly recognize the supported single-bowl subset. Reject other instructions.
    if len(b)>65536: return None
    try: s=b.decode('utf-8')
    except UnicodeError: return None
    m=re.search(r'(?im)^Ingredients\.\s*\n(.*?)^Method\.\s*\n(.*)$',s,re.S)
    if not m: return None
    ingredients={}
    for line in m[1].splitlines():
        x=re.fullmatch(r'\s*(\d{1,3})\s+(?:g|kg|pinches?|ml|l|cups?|teaspoons?|tablespoons?)\s+(.+?)\s*',line,re.I)
        if x: ingredients[x[2].lower()]=int(x[1])
    stack=[]; liquid=False; poured=False
    for line in m[2].splitlines():
        line=line.strip()
        if not line: continue
        if re.fullmatch(r'Serves 1\.',line,re.I): break
        x=re.fullmatch(r'Put (.+) into the 1st mixing bowl\.',line,re.I)
        if x and not liquid and not poured:
            v=ingredients.get(x[1].lower());
            if v is None or v>255 or len(stack)>=4096: return None
            stack.append(v)
        elif line.lower()=='liquefy contents of the 1st mixing bowl.' and not liquid and not poured: liquid=True
        elif line.lower()=='pour contents of the 1st mixing bowl into the 1st baking dish.' and liquid and not poured: poured=True
        else: return None
    return bytes(reversed(stack)) if poured and stack else None

# NIST P-256, explicitly restricted to this curve and SHA-256.
P=0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N=0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
G=(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
def point_add(a,b):
    if a is None:return b
    if b is None:return a
    x,y=a; u,v=b
    if x==u and (y+v)%P==0:return None
    m=((3*x*x-3)*pow(2*y,-1,P) if a==b else (v-y)*pow(u-x,-1,P))%P
    z=(m*m-x-u)%P
    return z,(m*(x-z)-y)%P

def point_mul(k):
    r=None; a=G
    while k:
        if k&1:r=point_add(r,a)
        a=point_add(a,a);k>>=1
    return r

def gf8(a,b):
    r=0
    while b:
        if b&1:r^=a
        a=((a<<1) ^ (0x11b if a&128 else 0))&255;b>>=1
    return r

def sbox_value(x):
    y=1 if x else 0
    if x:
        for _ in range(254):y=gf8(y,x)
    return y ^ ((y<<1)|(y>>7))&255 ^ ((y<<2)|(y>>6))&255 ^ ((y<<3)|(y>>5))&255 ^ ((y<<4)|(y>>4))&255 ^ 0x63

# Lazy generation to keep normal decoder startup cheap.
_SBOX=None
def aes256_encryptor(key):
    global _SBOX
    if len(key)!=32:raise ValueError('AES-256 key length')
    if _SBOX is None:_SBOX=tuple(sbox_value(i) for i in range(256))
    sbox=_SBOX; words=[list(key[i:i+4]) for i in range(0,32,4)]; rc=1
    for i in range(8,60):
        t=words[-1][:]
        if i%8==0:
            t=[sbox[x] for x in t[1:]+t[:1]];t[0]^=rc;rc=gf8(rc,2)
        elif i%8==4:t=[sbox[x] for x in t]
        words.append([a^b for a,b in zip(words[i-8],t)])
    rk=[sum(words[i:i+4],[]) for i in range(0,60,4)]
    def enc(block):
        if len(block)!=16:raise ValueError('AES block length')
        s=[a^b for a,b in zip(block,rk[0])]
        for rnd in range(1,15):
            s=[sbox[x] for x in s];s=[s[4*((c+r)%4)+r] for c in range(4) for r in range(4)]
            if rnd!=14:
                for i in range(0,16,4):
                    a,b,c,d=s[i:i+4];q=a^b^c^d
                    s[i:i+4]=[a^q^gf8(a^b,2),b^q^gf8(b^c,2),c^q^gf8(c^d,2),d^q^gf8(d^a,2)]
            s=[a^b for a,b in zip(s,rk[rnd])]
        return bytes(s)
    return enc

def gf128(x,y):
    z=0;v=y
    for i in range(127,-1,-1):
        if x>>i&1:z^=v
        v=(v>>1)^(0xe1000000000000000000000000000000 if v&1 else 0)
    return z

def aes_gcm_open(key,iv,ct,tag,aad=b''):
    if len(iv)!=12 or len(tag)!=16 or len(ct)>65536 or len(aad)>65536:raise ValueError('Unsupported GCM record size')
    enc=aes256_encryptor(key);j=iv+b'\0\0\0\1';h=int.from_bytes(enc(bytes(16)),'big');y=0
    for data in (aad,ct):
        for i in range(0,len(data),16):y=gf128(y^int.from_bytes(data[i:i+16].ljust(16,b'\0'),'big'),h)
    y=gf128(y^((len(aad)*8)<<64 | len(ct)*8),h)
    expected=(y^int.from_bytes(enc(j),'big')).to_bytes(16,'big')
    if not hmac.compare_digest(expected,tag):raise ValueError('GCM authentication failed')
    return b''.join(bytes(a^b for a,b in zip(ct[i:i+16],enc(iv+(2+i//16).to_bytes(4,'big')))) for i in range(0,len(ct),16))

def sealed_report(b):
    if len(b)>131072 or b'"sealed_report"' not in b or b'"signatures"' not in b:return None
    try:
        e=json.loads(b)
        if e['signature_algorithm']!='ECDSA' or e['curve'] not in ('secp256r1','P-256') or e['hash']!='SHA-256' or int(e['n'],16)!=N:return None
        pub=tuple(int(e['public_key'][k],16) for k in ('x','y'))
        v=e['sealed_report']
        if v['algorithm']!='AES-256-GCM' or v['key_derivation']!='SHA-256(d as exactly 32 unsigned big-endian bytes)':return None
        if not 2<=len(e['signatures'])<=128:return None
        groups={};pairs=0
        for row in e['signatures']:
            r,s=int(row['r'],16),int(row['s'],16);msg=row['message'].encode('utf-8')
            if not (0<r<N and 0<s<N):return None
            z=int.from_bytes(hashlib.sha256(msg).digest(),'big')
            for s0,z0 in groups.get(r,[]):
                pairs+=1
                if pairs>16:return None
                if z==z0:continue
                # Try both nonce signs (some libraries normalize s to low-S).
                for sa,sb in itertools.product((s,N-s),(s0,N-s0)):
                    if sa==sb:continue
                    k=(z-z0)*pow(sa-sb,-1,N)%N;d=(sa*k-z)*pow(r,-1,N)%N
                    if not k or not d:continue
                    q=point_mul(k)
                    if q is None or q[0]%N!=r or point_mul(d)!=pub:continue
                    key=hashlib.sha256(d.to_bytes(32,'big')).digest()
                    return aes_gcm_open(key,bytes.fromhex(v['iv']),bytes.fromhex(v['ciphertext']),bytes.fromhex(v['tag']),bytes.fromhex(v['associated_data']))
            groups.setdefault(r,[]).append((s,z))
    except (KeyError,ValueError,TypeError,AttributeError,OverflowError,RecursionError):return None
    return None

def deterministic_children(b,prefixes):
    """High-confidence extraction lane, independent from heuristic beam ranking."""
    if b.startswith(b'PK\x03\x04'):
        try:
            with zipfile.ZipFile(io.BytesIO(b)) as z:
                total=0
                for i in z.infolist()[:100]:
                    if i.is_dir() or i.flag_bits&1 or i.file_size>LIMIT-total:continue
                    with z.open(i) as f:d=f.read(LIMIT-total+1)
                    if len(d)>LIMIT-total:continue
                    total+=len(d)
                    # No path writes; do not emit private-key files in this special lane.
                    if b'PRIVATE KEY-----' not in d[:4096]:yield 'ZIP member: '+i.filename[:180],d
        except (ValueError,RuntimeError,OSError,zipfile.BadZipFile,NotImplementedError):pass
    yield from email_parts(b)
    if b.startswith(b'\x89PNG\r\n\x1a\n'):
        pos=8
        for _ in range(5000):
            if pos+12>len(b):break
            n=int.from_bytes(b[pos:pos+4],'big');end=pos+12+n
            if end>len(b):break
            if b[pos+4:pos+8]==b'IEND':
                if n==0 and end<len(b):yield 'PNG data after IEND',b[end:]
                break
            pos=end
    for label,func in [('Chef stack output (supported subset)',chef_output),('ECDSA repeated-r; public key verified; AES-GCM tag verified',sealed_report)]:
        d=func(b)
        if d:yield label,d
    if len(b)<=8192:
        s=b.strip()
        if len(s)>=8 and len(s)%2==0 and re.fullmatch(rb'[0-9a-fA-F]+',s):yield 'Hexadecimal',bytes.fromhex(s.decode())
    if 4<=len(b)<=4096:
        for p in prefixes:
            if not 4<=len(p)<=len(b):continue
            crib=bytes(x^y for x,y in zip(b,p))
            for n in range(1,min(32,len(crib)-1)+1):
                k=crib[:n]
                if all(x==k[i%n] for i,x in enumerate(crib)):
                    d=bytes(x^k[i%n] for i,x in enumerate(b))
                    if d.endswith(b'}') and all(32<=x<127 for x in d):yield f'Prefix-guided repeating XOR (period {n}; assumed offset 0)',d
