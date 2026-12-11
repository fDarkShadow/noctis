#!/usr/bin/env python3
"""newtelligence dasBlog mock — ct.ashx open redirect (CVE-2014-7292).

Environment:
  DASBLOG_MODE   vuln | patched (default)
                   vuln:    ct.ashx?&url=<any URL> -> 302 to that URL
                   patched: external URLs are ignored (200 on-site page)
  DASBLOG_DIR    install path ("" = web root, or "/dasBlog")
  DASBLOG_PAGE   default | reflector
                   reflector: not dasBlog — no footer on Login.aspx, but a
                   generic redirector on ct.ashx
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("DASBLOG_MODE", "patched")
DIR = os.environ.get("DASBLOG_DIR", "").rstrip("/")
PAGE = os.environ.get("DASBLOG_PAGE", "default")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path.lower()
        if path == DIR.lower() + "/login.aspx":
            foot = "" if PAGE == "reflector" else "<div>Powered by newtelligence dasBlog 2.3.9074.18820</div>"
            self._send(200, "<html><body><form>Login</form>%s</body></html>" % foot)
        elif path == DIR.lower() + "/ct.ashx":
            url = parse_qs(u.query).get("url", [""])[0]
            if url.startswith("http") and (MODE == "vuln" or PAGE == "reflector"):
                self._send(302, "", {"Location": url})
            else:
                self._send(200, "<html><body>click-through</body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
