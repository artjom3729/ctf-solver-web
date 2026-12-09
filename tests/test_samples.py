import base64, copy, email.message, email.policy, io, json, struct, unittest, zipfile, zlib
from pathlib import Path
from engine import analyze,Options
from sample_formats import aes256_encryptor,aes_gcm_open,chef_output,sealed_report
from browser_bridge import analyze_json

FIXTURE=Path(__file__).parent/'fixtures'/'synthetic_ecdsa.json'
def chef(flag):
    unique=list(dict.fromkeys(flag)); names={v:'ingredient'+str(i) for i,v in enumerate(unique)}
    return ('Test recipe.\n\nIngredients.\n'+'\n'.join(f'{v} g {names[v]}' for v in unique)+'\n\nMethod.\n'+'\n'.join(f'Put {names[v]} into the 1st mixing bowl.' for v in flag[::-1])+'\nLiquefy contents of the 1st mixing bowl.\nPour contents of the 1st mixing bowl into the 1st baking dish.\n\nServes 1.\n').encode()
def archive(files):
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED) as z:
        for n,v in files.items():z.writestr(n,v)
    return b.getvalue()
def eml(flag):
    def chunk(t,v):return struct.pack('>I',len(v))+t+v+struct.pack('>I',zlib.crc32(t+v))
    png=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',1,1,8,0,0,0,0))+chunk(b'IDAT',zlib.compress(b'\0\xff'))+chunk(b'IEND',b'')+archive({'flag.txt':flag})
    m=email.message.EmailMessage();m['Subject']='Synthetic test';m.set_content('Welcome!');m.add_attachment(png,maintype='image',subtype='png',filename='test.png');return m.as_bytes(policy=email.policy.SMTP)

class SampleTests(unittest.TestCase):
    def test_aes256_nist(self):
        enc=aes256_encryptor(bytes(range(32)))
        self.assertEqual(enc(bytes.fromhex('00112233445566778899aabbccddeeff')).hex(),'8ea2b7ca516745bfeafc49904b496089')
    def test_gcm_known_vector(self):
        self.assertEqual(aes_gcm_open(bytes(32),bytes(12),bytes.fromhex('cea7403d4d606b6e074ec5d3baf39d18'),bytes.fromhex('d0d1c8a799996bf0265b98b5d48ab919')),bytes(16))
    def test_ecdsa_authenticated(self):
        self.assertEqual(sealed_report(FIXTURE.read_bytes()),b'flag{synthetic_gcm}')
    def test_bad_tag_and_pub(self):
        for field in ('tag','public'):
            x=json.loads(FIXTURE.read_bytes())
            if field=='tag':x['sealed_report']['tag']='00'*16
            else:x['public_key']['x']='01'
            self.assertIsNone(sealed_report(json.dumps(x).encode()))
    def test_normalized_s(self):
        x=json.loads(FIXTURE.read_bytes());x['signatures'][1]['s']=hex(int(x['n'],16)-int(x['signatures'][1]['s'],16))[2:]
        self.assertEqual(sealed_report(json.dumps(x).encode()),b'flag{synthetic_gcm}')
    def test_chef_subset_and_reject(self):
        b=chef(b'flag{synthetic_chef}');self.assertEqual(chef_output(b),b'flag{synthetic_chef}')
        self.assertIsNone(chef_output(b.replace(b'Liquefy contents',b'Execute contents')))
    def test_mime_png_compressed_zip(self):
        r=analyze(eml(b'flag{synthetic_email}'),Options(prefix='flag{',depth=3,seconds=2))
        self.assertEqual(r['flags'][0]['value'],'flag{synthetic_email}');self.assertEqual(r['flags'][0]['path'],['MIME part 2: test.png','PNG data after IEND','ZIP member: flag.txt'])
    def test_crib_normal_mode(self):
        b=b'flag{synthetic_xor}';key=b'CODE';ct=bytes(x^key[i%len(key)] for i,x in enumerate(b)).hex().encode()
        for p in ('flag{','flag'):
            r=analyze(ct,Options(prefix=p,depth=2,seconds=2));self.assertEqual(r['flags'][0]['value'],b.decode())
    def test_archive_inferred_prefix(self):
        b=b'flag{synthetic_xor}';key=b'CODE';ct=bytes(x^key[i%len(key)] for i,x in enumerate(b)).hex().encode()
        data=archive({'a.hex':ct,'b.txt':chef(b'flag{synthetic_chef}'),'c.eml':eml(b'flag{synthetic_email}'),'d.json':FIXTURE.read_bytes()})
        r=analyze(data,Options(depth=4,seconds=3));self.assertEqual({f['value'] for f in r['flags'][:4]},{'flag{synthetic_xor}','flag{synthetic_chef}','flag{synthetic_email}','flag{synthetic_gcm}'})
    def test_browser_bridge_authenticated(self):
        r=json.loads(analyze_json(json.dumps({'kind':'text','data':FIXTURE.read_text(),'options':{'prefix':'flag{','depth':1}})))
        self.assertEqual(r['flags'][0]['evidence_rank'],4)
        self.assertEqual(r['flags'][0]['value'],'flag{synthetic_gcm}')
