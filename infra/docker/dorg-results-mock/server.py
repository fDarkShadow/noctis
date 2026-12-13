#!/usr/bin/env python3
"""DORG results.php mock. DORG_MODE: vuln (q reflected raw) | patched (q HTML-encoded) | echo (a fixed script
element for every request -> the plain-term control suppresses it) | other (no DORG page). DORG_DIR: default /dorg."""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("DORG_MODE", "patched")
DIR = os.environ.get("DORG_DIR", "/dorg")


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

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "other" or u.path != DIR + "/results.php":
            return self._send(404, "Not found")
        q = (parse_qs(u.query).get("q") or [""])[0]
        if MODE == "echo":
            m = re.search(r"noctis([0-9a-f]+)", q)
            el = "<script>noctis%s</script>" % (m.group(1) if m else "")
            return self._send(200, "<html><head><title>DORG Search results</title></head><body><img src=\"dorg.png\">%s</body></html>" % el)
        shown = q if MODE == "vuln" else html.escape(q)
        self._send(200, "<html><head><title>DORG Search results</title></head><body><img src=\"dorg.png\">Results for: %s</body></html>" % shown)

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
