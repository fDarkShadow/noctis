#!/usr/bin/env python3
"""Mock for SPIP 3.0.x with Security Screen < 1.1.8 — CVE-2013-4557 (connect parameter PHP injection).

Vuln: POST <SPIP_DIR>/spip.php with connect=??>><?php <code>#  — the typo'd str_replace of the
security screen lets "??>>" through, the value reaches a generated PHP file and the code runs
in the same request. Only the feed's probe snippet `echo md5(A*B);` is emulated (the md5 of the
product is printed after the page); anything else prints the page unchanged.
Flaky: the first POST gets no output (the NASL notes that happens), the second one runs.
Patched (Security Screen >= 1.1.8): the page is served and the connect value is dropped.
Reflect (TN): the raw request body is echoed into the page, nothing is executed.
SPIP_DIR (e.g. /spip) serves the application under a sub-directory.
"""
import hashlib
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SPIP_MODE", "patched")
BASE = os.environ.get("SPIP_DIR", "").rstrip("/")
SNIPPET = re.compile(r"\?>>\s*<\?php\s+echo md5\((\d+)\*(\d+)\);")
PAGE = ("<!DOCTYPE html><html><head><title>Mon site SPIP</title>"
        "<meta name=\"generator\" content=\"SPIP 3.0.3\" /></head><body><h1>Mon site SPIP</h1></body></html>\n")
calls = {"n": 0}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] in (BASE + "/spip.php", BASE + "/", BASE or "/"):
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if self.path.split("?")[0] != BASE + "/spip.php":
            return self._send(404, "Not found")
        form = urllib.parse.parse_qs(raw)
        connect = (form.get("connect") or [""])[0]
        if MODE == "reflect":
            return self._send(200, PAGE + "<pre>" + raw + "</pre>")
        if MODE in ("vuln", "flaky"):
            calls["n"] += 1
            if MODE == "flaky" and calls["n"] % 2 == 1:
                return self._send(200, PAGE)
            m = SNIPPET.search(connect)
            if m:
                out = hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
                return self._send(200, PAGE + out)
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
