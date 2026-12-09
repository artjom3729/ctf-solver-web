import base64, io, json, sqlite3, struct, unittest
from engine import analyze, Options, preview, clue_score, extra_text, pcapng_extract, bmp_extract, sqlite_extract
from browser_bridge import analyze_json
import time

class HistoricalTests(unittest.TestCase):
    def flag(self,b,expected='ECSC{synthetic}',**kw):
        r=analyze(b,Options(prefix='ECSC{',depth=kw.pop('depth',2),**kw))
        self.assertIn(expected,[x['value'] for x in r['flags']],r['flags'][:5]); return r
    def test_public_companion_unicode_coordinates(self):
        # Public 2025 CyberSpike companion-game clue, reconstructed from decoded text.
        expected='59° 28′ 16″ N, 24° 53′ 15″ E'
        r=analyze(expected.encode().hex(' ').encode(),Options(mode='english',depth=1))
        self.assertEqual(r['results'][0]['preview'],expected)
        self.assertEqual(r['flags'],[])
    def test_public_companion_double_base64(self):
        r=analyze(b'UzI5emJXOXpJRzl1SUdsdFpXeHBibVU9',Options(mode='english',depth=2))
        self.assertTrue(any(x['preview']=='Kosmos on imeline' for x in r['results']),r['results'][:2])
    def test_not_crypto_style(self):
        import codecs
        b=base64.b64encode(codecs.encode('ECSC{synthetic}','rot_13').encode())
        self.flag(b,depth=3)
    def test_nested_json(self):
        self.flag(json.dumps({'events':[{'payload':base64.b64encode(b'ECSC{synthetic}').decode()}]}).encode())
    def test_jsonl_records(self):
        data=b'{"event":"start"}\n'+json.dumps({'nested':{'payload':base64.b64encode(b'ECSC{synthetic}').decode()}}).encode()
        self.flag(data,depth=3)
    def test_xxd(self):
        b=b'ECSC{synthetic}'; dump='00000000: '+b[:8].hex(' ')+'  ASCII\n00000008: '+b[8:].hex(' ')+'  ASCII'
        r=self.flag(dump.encode(),depth=1); self.assertTrue(any(x['path']==['Offset-prefixed hex dump'] for x in r['flags']))
    def test_hexdump_c(self):
        b=b'ECSC{synthetic}';s='00000000  '+b[:8].hex(' ')+'  '+b[8:].hex(' ')+'  |'+b.decode()+'|'
        self.assertTrue(any(r==b for _,r in extra_text(s,Options(),0)))
    def test_base64_data_uri(self):
        self.flag(b'<img src="data:text/plain;base64,'+base64.b64encode(b'ECSC{synthetic}')+b'">',depth=1)
    def test_pem(self):
        self.flag(b'-----BEGIN DATA-----\n'+base64.b64encode(b'ECSC{synthetic}')+b'\n-----END DATA-----',depth=1)
    def test_little_endian_integer(self):
        self.flag(str(int.from_bytes(b'ECSC{synthetic}','little')).encode(),depth=1)
    def test_byte_addition(self):
        self.flag(bytes((x+87)%256 for x in b'ECSC{synthetic}'),depth=1,deep=True)
    def test_word_endian(self):
        b=b'ECSC{synthetic} ';self.flag(b''.join(b[i:i+4][::-1] for i in range(0,len(b),4)),depth=1)
    def test_unicode_normalization(self):
        self.flag('ＥＣＳＣ｛synthetic｝'.encode(),depth=1)
    def test_jpeg_metadata(self):
        payload=base64.b64encode(b'ECSC{synthetic}');b=b'\xff\xd8\xff\xfe'+struct.pack('>H',2+len(payload))+payload+b'\xff\xd9'
        self.flag(b,depth=2)
    def test_bmp_lsb(self):
        data=b'ECSC{synthetic}';bits=[(x>>i)&1 for x in data for i in range(7,-1,-1)];width=len(bits); row=b''.join(bytes([100+x,100,100]) for x in bits);row+=b'\0'*(-len(row)%4)
        bmp=b'BM'+struct.pack('<IHHI',54+len(row),0,0,54)+struct.pack('<IiiHHIIiiII',40,width,1,1,24,0,len(row),0,0,0,0)+row
        self.flag(bmp,depth=1)
    def test_pcapng_split_udp_stream(self):
        def block(t,b):
            b+=b'\0'*(-len(b)%4);n=len(b)+12;return struct.pack('<II',t,n)+b+struct.pack('<I',n)
        def packet(payload):
            udp=struct.pack('>HHHH',1111,2222,8+len(payload),0)+payload
            ip=b'\x45\x00'+struct.pack('>H',20+len(udp))+b'\x00'*4+b'\x40\x11\x00\x00'+bytes([192,0,2,1,192,0,2,2])+udp
            eth=b'\0'*12+b'\x08\x00'+ip
            return block(6,struct.pack('<IIIII',0,0,0,len(eth),len(eth))+eth)
        b=block(0x0a0d0d0a,struct.pack('<IHHq',0x1a2b3c4d,1,0,-1))+block(1,struct.pack('<HHI',1,0,65535))+packet(b'ECSC{syn')+packet(b'thetic}')
        r=self.flag(b,depth=1);self.assertTrue(any('PCAPNG' in ' '.join(x['path']) for x in r['flags']))
    @unittest.skipUnless(hasattr(sqlite3.Connection,'serialize') and hasattr(sqlite3.Connection,'deserialize'),'SQLite serialize optional')
    def test_sqlite_split_fields(self):
        db=sqlite3.connect(':memory:');db.execute('create table evidence(message blob)');db.execute('insert into evidence values (?)',(base64.b64encode(b'ECSC{synthetic}'),));db.commit();b=db.serialize();db.close();r=self.flag(b,depth=2);self.assertTrue(any('SQLite' in ' '.join(x['path']) for x in r['flags']),r['flags'])
    def test_malformed_pcapng(self):
        self.assertEqual(list(pcapng_extract(b'\x0a\x0d\x0d\x0a'+b'\0'*30,time.monotonic()+1)),[])
    def test_bridge_unicode(self):
        b='59° 26′ 00″ N, 24° 45′ 00″ E';r=json.loads(analyze_json(json.dumps({'kind':'text','data':b.encode().hex(),'options':{'mode':'english','depth':1}})))
        self.assertEqual(r['results'][0]['preview'],b)

if __name__=='__main__':unittest.main()
