import base64, json, threading, unittest, urllib.request, urllib.error
from unittest.mock import patch
from http.server import ThreadingHTTPServer
from server import Handler

class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        cls.host='127.0.0.1:'+str(cls.server.server_address[1]);cls.server.allowed_hosts={cls.host};cls.base='http://'+cls.host
        cls.thread=threading.Thread(target=cls.server.serve_forever,daemon=True);cls.thread.start()
    @classmethod
    def tearDownClass(cls): cls.server.shutdown();cls.server.server_close();cls.thread.join()
    def post(self,data,headers=None):
        return urllib.request.urlopen(urllib.request.Request(self.base+'/api/analyze',data=json.dumps(data).encode(),headers={'Content-Type':'application/json',**(headers or {})}),timeout=10)
    def test_routes(self):
        for path in ('/','/file','/text','/wiki','/wiki.json','/app.js','/style.css'):
            with self.subTest(path=path),urllib.request.urlopen(self.base+path) as r: self.assertEqual(r.status,200); self.assertTrue(r.read());self.assertIn('default-src',r.headers['Content-Security-Policy'])
    def test_text(self):
        with self.post({'kind':'text','data':'ZmxhZ3tzYW1wbGV9','options':{'prefix':'flag{','depth':2}}) as r: self.assertIn('flag{sample}',[x['value'] for x in json.load(r)['flags']])
    def test_origin(self):
        with self.assertRaises(urllib.error.HTTPError) as cm: self.post({'kind':'text','data':'hello'},{'Origin':'https://example.com'})
        self.assertEqual(cm.exception.code,403)
    def test_bad_request(self):
        with self.assertRaises(urllib.error.HTTPError) as cm: self.post({'kind':'file','data':'???'})
        self.assertEqual(cm.exception.code,400)
    def test_native_disabled_by_default(self):
        with urllib.request.urlopen(self.base+"/api/tools") as r: self.assertFalse(json.load(r)["enabled"])
        with self.post({"kind":"text","data":"hello","native":True}) as r: self.assertNotIn("native",json.load(r))
    def test_native_opt_in(self):
        self.server.native_tools=True
        try:
            with urllib.request.urlopen(self.base+"/api/tools") as r:
                inv=json.load(r); self.assertTrue(inv["enabled"]);self.assertEqual(len(inv["commands"]),65)
            payload={"kind":"file","data":base64.b64encode(b"hello").decode(),"filename":"demo.bin"}
            def fake(report,*args):
                report["native"]={"enabled":True};return report
            with patch("native_tools.enrich",side_effect=fake) as m:
                with self.post(payload) as r:self.assertNotIn("native",json.load(r))
                with self.post({**payload,"native":True}) as r:self.assertTrue(json.load(r)["native"]["enabled"])
                self.assertEqual(m.call_count,1)
        finally:self.server.native_tools=False
    def test_wiki(self):
        with urllib.request.urlopen(self.base+'/wiki.json') as r: a=json.load(r); self.assertEqual(len(a),194);self.assertEqual(len(set(x['id'] for x in a)),len(a))

if __name__=='__main__': unittest.main()
