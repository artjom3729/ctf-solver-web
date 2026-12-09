import base64, json, tempfile, unittest, sys
from pathlib import Path
from html.parser import HTMLParser
from browser_bridge import analyze_json
from build_wiki import articles
from scripts.build_pages import build, install_runtime, CORE, VERSION
import hashlib

ROOT=Path(__file__).resolve().parents[1]
class Links(HTMLParser):
    def __init__(self):super().__init__();self.urls=[]
    def handle_starttag(self,tag,attrs):
        for k,v in attrs:
            if k in ('href','src'):self.urls.append(v)

class PagesTests(unittest.TestCase):
    def test_wiki_coverage(self):
        wiki=json.loads((ROOT/'static/wiki.json').read_text()); self.assertEqual(wiki,json.loads(json.dumps(articles)))
        ids={a['id'] for a in wiki};self.assertEqual(len(ids),len(wiki));self.assertEqual(len(wiki),194)
        self.assertTrue({'cyberspike-2026','coverage-map','boot2root','networking','firmware','osint-geo','incident-ai','ecc','usb','memory','rev-mobile','mitigations'} <= ids)
        for a in wiki:
            self.assertTrue(a['cue']);self.assertGreaterEqual(len(a["blocks"]),2)
    def test_static_paths(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'dist';build(out,assets_only=True)
            for page in ('index.html','text.html','wiki.html'):
                parser=Links();html=(out/page).read_text();parser.feed(html)
                for url in parser.urls:
                    self.assertTrue(url.startswith('./'),url);self.assertTrue((out/url).is_file(),url)
                self.assertIn('wasm-unsafe-eval',html)
            self.assertIn('worker.js',(out/'sw.js').read_text());self.assertTrue((out/'.nojekyll').is_file())
    def test_bridge_nested(self):
        data=base64.b64encode(b'flag{bridge}'.hex().encode()).decode()
        report=json.loads(analyze_json(json.dumps(dict(kind='text',data=data,options={'prefix':'flag{'}))))
        self.assertIn('flag{bridge}',[r['value'] for r in report['flags']])
    def test_bridge_binary(self):
        data=base64.b64encode(bytes(x^93 for x in b'flag{binary}')).decode()
        report=json.loads(analyze_json(json.dumps(dict(kind='file',data=data,options={'prefix':'flag{'}))))
        self.assertIn('flag{binary}',[r['value'] for r in report['flags']])
    def test_bridge_validation(self):
        for payload in [dict(kind='file',data='???'),dict(kind='wrong',data='test'),dict(kind='text',data=4)]:
            with self.subTest(payload=payload),self.assertRaises(ValueError):analyze_json(json.dumps(payload))
    def test_runtime_manifest_resolution(self):
        # Synthetic package manifest: tests recursive copy/hash verification only, not WASM execution.
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/'runtime';src.mkdir();dest=Path(d)/'out'
            for n in CORE:(src/n).write_bytes(b'test')
            packages={}
            for n,deps in [('lzma',[]),('hashlib',['openssl']),('openssl',[])]:
                f=n+'.zip';content=n.encode();(src/f).write_bytes(content)
                packages[n]={'depends':deps,'file_name':f,'sha256':hashlib.sha256(content).hexdigest()}
            (src/'pyodide-lock.json').write_text(json.dumps({'info':{'version':VERSION},'packages':packages}))
            install_runtime(dest,src)
            self.assertTrue((dest/'openssl.zip').is_file())
            (src/'openssl.zip').write_bytes(b'wrong')
            with self.assertRaises(ValueError):install_runtime(dest,src)

if __name__=='__main__':unittest.main()
