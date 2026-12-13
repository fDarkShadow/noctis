#!/usr/bin/env python3
"""Basilic <= 1.5.14 Config/diff.php command injection mock.

Pure simulation (no subprocess, no PHP): Config/diff.php answers 200. In vuln mode a file parameter of the
form ";<cmd>" runs the command (only `echo` with $((a+b)) arithmetic expansion and `id`) and its output
is printed in the reply.

BASILIC_MODE
  vuln     the injected command runs.
  patched  the file parameter is ignored.
  echo     not this bug: every page answers 200 and reflects the request line unexpanded.
BASILIC_DIR: install folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("BASILIC_MODE", "patched")
DIR = os.environ.get("BASILIC_DIR", "").rstrip("/")
ARITH = re.compile(r"\$\(\(\s*(-?\d+)\s*([-+*])\s*(-?\d+)\s*\)\)")
FILE = re.compile(r"[?&]file=;(.*?)(?:&|$)")


def run(cmd):
    cmd = cmd.strip()
    if cmd == "id":
        return "uid=33(www-data) gid=33(www-data)"
    if cmd.startswith("echo "):
        def calc(m):
            a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
            return str(a + b if op == "+" else a - b if op == "-" else a * b)
        return ARITH.sub(calc, cmd[5:])
    return ""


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
        raw = unquote(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % html.escape(raw))
            return
        if raw.split("?")[0] != DIR + "/Config/diff.php":
            self._send(404, "Not found")
            return
        out = ""
        m = FILE.search(raw)
        if MODE == "vuln" and m:
            out = run(m.group(1))
        self._send(200, "<html><body><pre>diff\n%s</pre></body></html>" % html.escape(out))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
