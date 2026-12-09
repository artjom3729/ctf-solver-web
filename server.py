"""Local-only web server for CTF Workbench. Python 3.10+; no dependencies."""
from __future__ import annotations
import argparse, base64, binascii, json, mimetypes, os, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
from engine import analyze, Options, MAX_INPUT

ROOT=Path(__file__).resolve().parent
STATIC=ROOT/'static'
MAX_REQUEST=12*1024*1024
# Keep CPU-heavy analysis single-flight; do not make a public multi-tenant service.
SLOT=threading.BoundedSemaphore(1)

class Handler(BaseHTTPRequestHandler):
    server_version='CTFWorkbench/5.0'
    def reply(self,status,content,typ='application/json; charset=utf-8'):
        self.send_response(status); self.send_header('Content-Type',typ); self.send_header('Content-Length',str(len(content)))
        self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('X-Frame-Options','DENY')
        self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        self.send_header('Referrer-Policy','no-referrer'); self.end_headers(); self.wfile.write(content)
    def json(self,status,obj): self.reply(status,json.dumps(obj,ensure_ascii=True,separators=(',',':')).encode())
    def do_GET(self):
        path=urlsplit(self.path).path
        if path=='/api/tools':
            if self.headers.get('Host','') not in self.server.allowed_hosts: return self.json(403,{'error':'Host not allowed'})
            if not getattr(self.server,'native_tools',False): return self.json(200,{'enabled':False})
            from native_tools import inventory
            return self.json(200,{'enabled':True,**inventory()})
        routes={'/':'index.html','/file':'index.html','/text':'index.html','/wiki':'index.html','/app.js':'app.js','/style.css':'style.css','/wiki.json':'wiki.json','/favicon.svg':'favicon.svg'}
        if path not in routes: return self.json(404,{'error':'Not found'})
        file=STATIC/routes[path]; self.reply(200,file.read_bytes(),mimetypes.guess_type(file.name)[0] or 'application/octet-stream')
    def do_POST(self):
        if urlsplit(self.path).path!='/api/analyze': return self.json(404,{'error':'Not found'})
        # Browser same-origin check, including DNS rebinding protection for default loopback host.
        host=self.headers.get('Host',''); origin=self.headers.get('Origin')
        if host not in self.server.allowed_hosts: return self.json(403,{'error':'Host not allowed. Configure --allow-host for a trusted private hostname.'})
        if origin and urlsplit(origin).netloc!=host: return self.json(403,{'error':'Cross-origin requests are not allowed.'})
        if self.headers.get('Content-Type','').split(';')[0]!='application/json': return self.json(415,{'error':'Expected application/json.'})
        try: n=int(self.headers.get('Content-Length','0'))
        except ValueError: return self.json(400,{'error':'Invalid content length.'})
        if n<=0 or n>MAX_REQUEST: return self.json(413,{'error':'Request too large or empty (8 MiB input maximum).'} )
        if not SLOT.acquire(False): return self.json(429,{'error':'Another analysis is running; retry when it finishes.'})
        try:
            self.connection.settimeout(30)
            payload=json.loads(self.rfile.read(n))
            if not isinstance(payload,dict): raise ValueError('Expected JSON object.')
            if payload.get('kind')=='file':
                b=base64.b64decode(payload.get('data',''),validate=True); name=str(payload.get('filename','upload'))[:256]
            elif payload.get('kind')=='text':
                v=payload.get('data','')
                if not isinstance(v,str): raise ValueError('Text must be a string.')
                b=v.encode(); name='Pasted text'
            else: raise ValueError('Unknown input kind.')
            if len(b)>MAX_INPUT: raise ValueError('Input exceeds 8 MiB.')
            opt=Options.parse(payload.get('options',{}))
            result=analyze(b,opt,name)
            if getattr(self.server,'native_tools',False) and payload.get('native') is True and payload['kind']=='file':
                from native_tools import enrich
                result=enrich(result,b,opt,name)
            self.json(200,result)
        except (ValueError,TypeError,OverflowError,UnicodeError,binascii.Error,RecursionError) as e: self.json(400,{'error':str(e)[:250]})
        except (BrokenPipeError,ConnectionResetError,TimeoutError): pass
        except Exception as e:
            # Never include uploaded contents in logs or internal traceback in the response.
            print('Analysis error:',type(e).__name__,flush=True); self.json(500,{'error':'Unexpected analysis error. Try a smaller input.'})
        finally: SLOT.release()
    def log_message(self,fmt,*args):
        # Paths only; no request payloads.
        super().log_message(fmt,*args)


def main():
    p=argparse.ArgumentParser(description=__doc__); p.add_argument('--host',default=os.getenv('HOST','127.0.0.1')); p.add_argument('--port',type=int,default=int(os.getenv('PORT','8765'))); p.add_argument('--allow-host',action='append',default=[],help='Exact Host header, including port where applicable; private deployments only.')
    p.add_argument('--native-tools',action='store_true',help='Opt in to fixed native file inspection; Linux loopback VM only.')
    a=p.parse_args()
    if a.native_tools and (a.host not in ('127.0.0.1','localhost') or a.allow_host or os.name!='posix' or (hasattr(os,'geteuid') and os.geteuid()==0)): p.error('--native-tools requires a non-root POSIX process bound to loopback with no extra hosts')
    server=ThreadingHTTPServer((a.host,a.port),Handler); port=server.server_address[1]; server.allowed_hosts={f'127.0.0.1:{port}',f'localhost:{port}',f'{a.host}:{port}',*a.allow_host}
    server.native_tools=a.native_tools
    print(f'CTF Workbench: http://{a.host}:{port} (Ctrl+C to stop)',flush=True)
    if a.host not in ('127.0.0.1','localhost','::1'): print('WARNING: No authentication/TLS. Use only a trusted private network or local Docker port binding.',flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()

if __name__=='__main__': main()
