import base64, bz2, gzip, hashlib, io, json, lzma, struct, tarfile, unittest, wave, zipfile, zlib
from engine import analyze, Options, bounded_decompress, MAX_BLOB

class EngineTests(unittest.TestCase):
    def flag(self, data, value='flag{sample}', **kwargs):
        r=analyze(data,Options(prefix='flag{',**kwargs)); self.assertIn(value,[x['value'] for x in r['flags']],r['flags'][:4]); return r
    def test_plain(self): self.flag(b'hello\0flag{sample}\0bye')
    def test_base64_hex(self):
        r=self.flag(base64.b64encode(b'flag{sample}'.hex().encode())); self.assertTrue(any(x['path']==['Base64','Hexadecimal'] for x in r['flags'] if x['value']=='flag{sample}'))
    def test_base32(self): self.flag(base64.b32encode(b'flag{sample}'))
    def test_double_base64(self): self.flag(base64.b64encode(base64.b64encode(b'flag{sample}')))
    def test_compression(self):
        for f in (gzip.compress,bz2.compress,lzma.compress,zlib.compress):
            with self.subTest(f=f): self.flag(f(b'flag{sample}'))
    def test_nested_compression(self): self.flag(base64.b64encode(gzip.compress(b'flag{sample}')))
    def test_xor(self): self.flag(bytes(x^93 for x in b'flag{sample}'))
    def test_xor_prefix_guided(self): self.flag(bytes(x^123 for x in b'\x00'*5000+b'flag{sample}'))
    def test_repeating_xor(self): self.flag(bytes(x^b'key'[i%3] for i,x in enumerate(b'flag{sample}')),keys=('key',))
    def test_utf16(self): self.flag('flag{sample}'.encode('utf-16-le'))
    def test_url(self): self.flag(b'flag%7Bsample%7D')
    def test_english(self):
        for s in (b'khoor zruog',b'.... . .-.. .-.. --- / .-- --- .-. .-.. -..', b'68656c6c6f20776f726c64'):
            with self.subTest(s=s):
                r=analyze(s,Options(mode='english')); self.assertFalse(r['flags']); self.assertTrue(any(x['preview'].lower()=='hello world' for x in r['results'][:12]))
    def test_custom_prefix(self):
        r=analyze(b'cyberspike{EXAMPLE}',Options(prefix='cyberspike{'));self.assertEqual(r['flags'][0]['value'],'cyberspike{EXAMPLE}')
    def test_zip_nested(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED) as z: z.writestr('../do-not-extract.txt',base64.b64encode(b'flag{sample}'))
        self.flag(b.getvalue())
    def test_tar(self):
        b=io.BytesIO(); data=b'flag{sample}'
        with tarfile.open(fileobj=b,mode='w') as t:
            i=tarfile.TarInfo('note.txt');i.size=len(data);t.addfile(i,io.BytesIO(data))
        self.flag(b.getvalue())
    def test_png_lsb(self):
        flag=b'flag{sample}'; bits=[(x>>i)&1 for x in flag for i in range(7,-1,-1)]
        def chunk(name,data): return struct.pack('>I',len(data))+name+data+struct.pack('>I',zlib.crc32(name+data))
        hdr=struct.pack('>IIBBBBB',len(bits),1,8,0,0,0,0)
        data=b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',hdr)+chunk(b'IDAT',zlib.compress(b'\0'+bytes(120+x for x in bits)))+chunk(b'IEND',b'')
        r=self.flag(data);self.assertTrue(any('PNG all bit 0' in ' '.join(x['path']) for x in r['flags'] if x['value']=='flag{sample}'))
    def test_wav_lsb(self):
        flag=b'flag{sample}';bits=[(x>>i)&1 for x in flag for i in range(7,-1,-1)];f=io.BytesIO()
        with wave.open(f,'wb') as w: w.setnchannels(1);w.setsampwidth(1);w.setframerate(8000);w.writeframes(bytes(120+x for x in bits))
        self.flag(f.getvalue())
    def test_zero_width(self):
        b=''.join('\u200b' if (x>>i)&1==0 else '\u200c' for x in b'flag{sample}' for i in range(7,-1,-1)).encode();self.flag(b)
    def test_expansion_limit(self):
        with self.assertRaises(ValueError): bounded_decompress(gzip.compress(b'a'*(MAX_BLOB+1)),'gzip')
    def test_report_hash(self):
        r=analyze(b'hello world',Options(mode='english',depth=1));self.assertEqual(r['file']['sha256'],hashlib.sha256(b'hello world').hexdigest());json.dumps(r)
    def test_malformed(self):
        for b in (b'PK\x03\x04broken',b'\x89PNG\r\n\x1a\ninvalid',b'\x00'*50,b'%%%%',b'\xff\xfe\xff'):
            with self.subTest(b=b): self.assertIn('results',analyze(b,Options(depth=1)))

if __name__=='__main__': unittest.main()
