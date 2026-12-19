#!/usr/bin/env python3
"""EasyGuppy printfaq.php pg directory traversal mock (CVE-2005-3156).

GP3156_MODE:
  vuln     POST <dir>/printfaq.php with pg=/../..../<file>%00 includes that file (etc/passwd, windows/win.ini,
           winnt/win.ini); only POST (the GET filter rejects ".."); any other target is a missing include
  patched  pg is stripped of traversal, no file is included
  dump     honeypot: every request on every path answers a passwd dump under a GuppY title
GP3156_DIR: install folder, default "" (web root); other paths answer 404 (dump answers everywhere).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("GP3156_MODE", "patched")
DIR = os.environ.get("GP3156_DIR", "").rstrip("/")

FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, post):
        parts = urlsplit(self.path)
        if MODE == "dump":
            self._send(200, "<html><head><title>GuppY - FAQ</title></head><body><pre>%s</pre></body></html>" % FILES["etc/passwd"])
            return
        if parts.path != DIR + "/printfaq.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        body = ""
        if post:
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")
            # raw body keeps "%00" literal; decode it like PHP would (NUL cuts the include suffix)
            params["pg"] = dict(p.split("=", 1) for p in raw.split("&") if "=" in p).get("pg", params.get("pg", ""))
            params["pg"] = unquote(params["pg"])
        pg = params.get("pg", "")
        if "../" in parts.query:
            self._send(200, "<html><head><title>GuppY - Error</title></head><body>Forbidden</body></html>")
            return
        if MODE == "vuln" and post and "\x00" in pg:
            path = pg.split("\x00")[0]
            norm = path.replace("/..", "").lstrip("/")
            norm = norm.lower()
            if norm in ("windows/win.ini",):
                body = FILES["windows/win.ini"]
            elif norm == "etc/passwd":
                body = FILES["etc/passwd"]
        self._send(200, "<html><head><title>GuppY - FAQ</title></head><body>"
                        "<h1>FAQ</h1><pre>%s</pre></body></html>" % body)

    def do_GET(self):
        self._handle(False)

    def do_POST(self):
        self._handle(True)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
