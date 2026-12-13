#!/usr/bin/env python3
"""Horde Chora mock under /chora. CHORA_MODE: vuln (diff.php runs the shell expression injected in num) | patched
(num is sanitised, the expression is ignored) | echo (the reply repeats the query but never evaluates it)
| norepo (cvs.php lists no file) | folder (the file is one folder deep)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote
from mocklib import serve

MODE = os.environ.get("CHORA_MODE", "patched")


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
        u = urlsplit(self.path)
        p = u.path
        if p == "/chora/cvs.php":
            if MODE == "norepo":
                return self._send(200, "<html>empty repository</html>")
            if MODE == "folder":
                return self._send(200, '<html><img src="folder.gif" alt="">&nbsp;src/</a></html>')
            return self._send(200, '<html><a href="/chora/co.php/main.c?r=1.1">main.c</a></html>')
        if p == "/chora/cvs.php/src":
            return self._send(200, '<html><a href="/chora/co.php/src/util.c?r=1.1">util.c</a></html>')
        if p in ("/chora/diff.php/main.c", "/chora/diff.php/src/util.c"):
            q = unquote(u.query)
            out = "--- 1.1\n+++ 1.1\n"
            if MODE == "echo":
                out += q
            if MODE in ("vuln", "folder"):
                m = re.search(r"num=3;echo \$\(\((\d+)\*(\d+)\)\);", q)
                if m:
                    out += str(int(m.group(1)) * int(m.group(2))) + "\n"
            return self._send(200, out, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
