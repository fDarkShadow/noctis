#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln:    searchtype / yr echoed raw
# patched: everything HTML-encoded
# echo:    vulnerable mode that additionally reflects EVERY parameter raw
#          (a request-echo server) -> witness reflects, no finding
MODE = os.environ.get("CLEVERCOPY_MODE", "patched")
VULN = MODE in ("vuln", "echo")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        enc = (lambda s: s) if VULN else escape
        extra = ""
        if MODE == "echo":
            extra = "<pre>%s</pre>" % "".join(v for vs in q.values() for v in vs)
        if u.path in ("/results.php", "/categorysearch.php"):
            v = q.get("searchtype", [""])[0]
            t = q.get("searchterm", [""])[0]
            self._send(200, '<html><body><h1>Clever Copy</h1><form><input type="hidden" '
                            'name="searchtype" value="%s">Results for %s</form>%s</body></html>'
                       % (enc(v), escape(t), extra))
        elif u.path == "/calendar.php":
            v = q.get("yr", ["2005"])[0]
            self._send(200, "<html><body><h1>Clever Copy</h1><p>Calendar %s</p>%s</body></html>"
                       % (enc(v), extra))
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
