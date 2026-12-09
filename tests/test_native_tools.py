import base64, importlib.util, json, shutil, tempfile, unittest, sys
from pathlib import Path
from unittest.mock import patch
from engine import analyze, Options
from native_tools import enrich, inventory, run_command, tags, SPECS, MAX_OUTPUT, ocr_candidates
from tool_catalog import TOOLS, LIBRARIES
from tool_wiki import slug
from build_wiki import articles

class NativeTests(unittest.TestCase):
    def test_catalog_coverage(self):
        ids={a['id'] for a in articles}
        self.assertEqual(len(LIBRARIES),24)
        self.assertEqual(len(TOOLS),65)
        for tool in TOOLS:self.assertIn(slug(tool['name']),ids)
        for name,_,_,_ in LIBRARIES:self.assertIn(slug(name+' Python'),ids)
    def test_advisor(self):
        r=analyze(b'\x7fELF'+b'\0'*64,Options(seconds=.1),'demo')
        self.assertIn('Ghidra',r['recommended_tools']);self.assertIn('readelf',r['recommended_tools'])
        r=analyze(b'{"ciphertext":"aabb"}',Options(seconds=.1),'demo.json')
        self.assertIn('jq',r['recommended_tools']);self.assertIn('SageMath',r['recommended_tools'])
    def test_inventory(self):
        r=inventory();self.assertEqual(len(r['commands']),65);self.assertEqual(len(r['libraries']),24)
    def test_fixed_command_selection_and_merge(self):
        data=b'\x89PNG\r\n\x1a\n'+b'\0'*32;opt=Options(prefix='flag{',seconds=.1)
        calls=[]
        def fake(argv,folder,timeout):
            calls.append(argv);self.assertEqual((folder/'artifact').read_bytes(),data)
            if argv[0]=='tesseract':return 'completed',b'flag{synthetic_ocr}'
            return 'missing',b''
        with patch('native_tools.run_command',side_effect=fake):r=enrich(analyze(data,opt,'../not-a-command.png'),data,opt,'../not-a-command.png')
        self.assertIn('flag{synthetic_ocr}',[x['value'] for x in r['flags']]);self.assertTrue(any(x['path'][0]=='Native tesseract stdout' for x in r['flags']));self.assertTrue(all('not-a-command' not in ' '.join(x) for x in calls));self.assertNotIn('tshark',[x[0] for x in calls]);self.assertNotIn('gdb',[x[0] for x in calls]);self.assertTrue(any(x['status']=='missing' for x in r['native']['tools']))
    def test_failed_output_not_a_flag(self):
        data=b'hello';opt=Options(prefix='flag{',seconds=.1)
        with patch('native_tools.run_command',return_value=('exit 1',b'flag{error_decoy}')):r=enrich(analyze(data,opt),data,opt,'x')
        self.assertNotIn('flag{error_decoy}',[x['value'] for x in r['flags']])
    def test_english_only(self):
        data=b'hello';opt=Options(mode='english',seconds=.1)
        with patch('native_tools.run_command',return_value=('completed',b'flag{not_requested}')):r=enrich(analyze(data,opt),data,opt,'x')
        self.assertFalse(r['flags'])
    def test_ocr_normalization(self):
        self.assertEqual(ocr_candidates(b"Flag {OCRTEST }",Options(prefix="flag{")),["flag{OCRTEST}"])
        self.assertEqual(ocr_candidates(b"Flag {OCRTEST }",Options(mode="english")),[])
        self.assertEqual(ocr_candidates(b"flag{OCRTEST}",Options(prefix="flag{")),[])
    def test_timeout_and_cap(self):
        with tempfile.TemporaryDirectory() as d:
            status,out=run_command((sys.executable,'-c','import time; time.sleep(5)'),Path(d),.1);self.assertEqual(status,'timeout')
            status,out=run_command((sys.executable,'-c','print("a"*200000)'),Path(d),2);self.assertEqual(status,'output capped');self.assertEqual(len(out),MAX_OUTPUT)
    @unittest.skipUnless(shutil.which('strings'),'GNU strings missing')
    def test_real_native_strings(self):
        data=b'\0'+ 'flag{wide_text}'.encode('utf-16le')+b'\0';opt=Options(prefix='flag{',seconds=.1)
        r=enrich(analyze(data,opt),data,opt,'x');self.assertIn('flag{wide_text}',[x['value'] for x in r['flags']]);self.assertTrue(any(x['name']=='strings UTF-16LE' and x['status']=='completed' for x in r['native']['tools']))
    @unittest.skipUnless(all(importlib.util.find_spec(m) for m in ("cv2","PIL","numpy")),"optional QR dependencies missing")
    def test_real_qr(self):
        data=(Path(__file__).parent/"fixtures/synthetic_qr.png").read_bytes();opt=Options(prefix="flag{",seconds=.2)
        r=enrich(analyze(data,opt),data,opt,"test.png");self.assertEqual(r["flags"][0]["value"],"flag{synthetic_qr}");self.assertTrue(any(x["name"]=="OpenCV QR" and x["status"]=="completed" for x in r["native"]["tools"]))
    @unittest.skipUnless(shutil.which('jq'),'jq missing')
    def test_real_jq(self):
        data=b'{"nested":{"clue":"flag{json_data}"}}';opt=Options(prefix='flag{',seconds=.1)
        r=enrich(analyze(data,opt),data,opt,'data.json');self.assertTrue(any(x['name']=='jq' and x['status']=='completed' for x in r['native']['tools']))
