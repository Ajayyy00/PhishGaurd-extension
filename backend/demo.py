"""Serve one inert page on loopback only. No form data, request or address logs."""
from http.server import BaseHTTPRequestHandler, HTTPServer

HTML=b"""<!doctype html><html lang=en><meta charset=utf-8><title>PhishGuard local lab</title>
<style>body{background:#f0f6fa;color:#162f49;margin:10vh auto;width:min(86%,640px);font:18px/1.6 system-ui}
main{background:white;padding:40px;border-top:6px solid #067667}button,input{padding:12px;font:inherit}
button{background:#075c57;color:white;border:none;border-radius:6px}small{color:#006659;font-weight:bold}</style>
<main><small>PHISHGUARD / LOCAL OBSERVATION</small><h1>Watch a form change</h1>
<p>Open the extension and choose Observe page. Then press the button and reopen the popup.
Do not enter any data. This page has no login or payment service.</p>
<button type=button>Add read-only field</button><form method=post></form></main>
<script>document.querySelector('button').onclick=e=>{
 const f=document.createElement('input'); f.type='password'; f.readOnly=true;
 f.autocomplete='off';f.setAttribute('aria-label','Read-only demonstration');f.placeholder='Read only';
 document.querySelector('form').replaceChildren(f);e.target.textContent='Replace read-only field';f.focus()
}</script></html>"""

class Demo(BaseHTTPRequestHandler):
    def log_message(self,*args): pass

    def do_GET(self):
        if self.path!='/' or self.headers.get('Host')!='127.0.0.1:18571':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Length',str(len(HTML)))
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(HTML)

if __name__=='__main__':
    with HTTPServer(('127.0.0.1',18571),Demo) as server:
        print('Open http://127.0.0.1:18571/ in the dedicated profile. Ctrl+C stops this page.')
        try: server.serve_forever()
        except KeyboardInterrupt: pass
