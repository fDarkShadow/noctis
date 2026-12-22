#!/usr/bin/env python3
"""manga-image-translator shared API: vuln (no nonce), patched (nonce required), filtered (no builtins), echo (other app)."""
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("MANGA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    locked = False

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/simple_execute/add_progress_hook":
            return self._send(404, '{"detail":"Not Found"}', "application/json")
        if MODE == "patched":
            return self._send(401, '{"detail":"Nonce does not match"}', "application/json")
        if MODE == "filtered":  # like share.py: the lock taken before unpickling is never released
            if Handler.locked:
                return self._send(429, '{"detail":"some Method is already being executed."}', "application/json")
            Handler.locked = True
            return self._send(500, "Internal Server Error")
        if MODE == "echo":
            return self._send(500, "add_progress_hook() failed on keyword argument: " + body)
        m = re.search(r"^\(V'NOCTIS'\+str\((\d+)\*(\d+)\)$", body, re.M)
        if not m or not body.startswith("(cbuiltins\neval\n("):
            return self._send(500, "Internal Server Error")
        key = "NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(500, '{"detail":"MangaTranslator.add_progress_hook() got an unexpected keyword argument \'%s\'"}' % key,
                   "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
