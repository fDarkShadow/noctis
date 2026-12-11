#!/usr/bin/env python3
import os
from html import escape
from urllib.parse import urlsplit, parse_qs, unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("NUKED_KLAN_MODE", "patched") == "vuln"
# NUKED_KLAN_ECHO=1: request-echo honeypot (every request answered 200 with the request echoed back)
ECHO = os.environ.get("NUKED_KLAN_ECHO") == "1"


def echo_page(h):
    """Request-echo honeypot: HTTP 200 with the raw request line and headers."""
    txt = h.requestline + "\n" + "".join("%s: %s\n" % kv for kv in h.headers.items())
    return "<html><body><pre>" + txt + "</pre>\n" + unquote(txt) + "</body></html>"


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
        if ECHO:
            return self._send(200, echo_page(self))
        u = urlsplit(self.path)
        if u.path in ("/", "/index.php"):
            q = parse_qs(u.query)
            if q.get("file", [""])[0] == "Liens":
                v = q.get("op", [""])[0]
                shown = v if VULN_MODE else escape(v)
                self._send(200, '<html><body><h2>Liens</h2><a href="index.php?file=Liens&op=%s">'
                                'retour</a></body></html>' % shown)
            else:
                self._send(200, "<html><head><title>Nuked-klaN 1.3b</title></head>"
                                "<body><h1>Nuked-klaN - CMS</h1></body></html>")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
