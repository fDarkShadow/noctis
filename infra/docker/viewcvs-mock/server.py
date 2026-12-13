#!/usr/bin/env python3
"""ViewCVS mock — CVE-2002-0771 (cvsroot printed unescaped in the error page).

VIEWCVS_MODE  vuln | patched (cvsroot HTML-escaped) | reflector (not ViewCVS:
              prints every parameter unescaped)
VIEWCVS_PATH  served location, default /cgi-bin/viewcvs.cgi/
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("VIEWCVS_MODE", "patched")
PATH = os.environ.get("VIEWCVS_PATH", "/cgi-bin/viewcvs.cgi/")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != PATH:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(url.query, keep_blank_values=True))
        if MODE == "reflector":
            body = "".join("<p>%s=%s</p>" % (k, v) for k, v in q.items())
            self._send(200, "<html><body>The CVS root \"%s\" is unknown%s</body></html>"
                       % (q.get("cvsroot", ""), body))
            return
        root = q.get("cvsroot")
        if root is None:
            self._send(200, "<html><head><title>ViewCVS</title></head><body>CVS Repository</body></html>")
            return
        if MODE != "vuln":
            root = html.escape(root)
        self._send(200, "<html><head><title>Error</title></head><body><h3>An Exception Occurred</h3>"
                   "<pre>The CVS root \"%s\" is unknown</pre></body></html>" % root)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
