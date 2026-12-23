#!/usr/bin/env python3
"""MGB OpenSource Guestbook 0.7.0.2: email.php quotes a non-numeric id without escaping it."""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MGB_MODE", "patched") == "vuln"
UNION = re.compile(r"^a' union select concat\(0x([0-9a-f]+),md5\((\d+)\)\),0x[0-9a-f]+,1#$")
PAGE = ("<html><head><title>powered by MGB OpenSource Guestbook</title></head><body>"
        "<h1>MGB OpenSource Guestbook</h1>{}</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/email.php":
            return self._send(404, "Not found")
        ident = parse_qs(url.query).get("id", [""])[0]
        m = UNION.match(ident)
        if VULN and m:
            name = bytes.fromhex(m.group(1)).decode() + hashlib.md5(m.group(2).encode()).hexdigest()
            return self._send(200, PAGE.format(f"<p>This email will be send to:&nbsp; {name}</p>"))
        # Patched: the id is bound as a parameter, so no entry matches.
        self._send(200, PAGE.format("<p>This user refuses to receive emails!</p>"))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
