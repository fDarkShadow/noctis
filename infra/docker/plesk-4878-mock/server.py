#!/usr/bin/env python3
"""Mock Parallels Plesk Panel /phppath/php — CVE-2013-4878.

vuln    : /phppath/php is php-cgi behind a ScriptAlias. A query without '='
          becomes argv; with `-d allow_url_include=on -d auto_prepend_file=php://input`
          the body is "executed". Only the inert expression
          `<?php echo "<marker>".(A*B);?>` is understood (regex, never eval).
patched : no /phppath alias (404), the panel login page is served on /.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, unquote_plus

from mocklib import serve

VULN_MODE = os.environ.get("PLESK_4878_MODE", "patched") == "vuln"
ARITH = re.compile(rb'<\?php echo "([A-Za-z0-9]{1,32})"\.\((\d{1,9})\*(\d{1,9})\);\?>')


def ini_overrides(query):
    if not query or "=" in query:
        return {}
    argv = [unquote_plus(p) for p in query.split("+")]
    ini = {}
    for i, a in enumerate(argv[:-1]):
        if a == "-d":
            k, _, v = argv[i + 1].partition("=")
            ini[k.strip()] = v.strip()
    return ini


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, body):
        raw_path, _, query = self.path.partition("?")
        path = unquote(raw_path)
        if path == "/phppath/php" and VULN_MODE:
            out = b""
            ini = ini_overrides(query)
            if ini.get("allow_url_include") in ("on", "1") and ini.get("auto_prepend_file") == "php://input":
                m = ARITH.search(body)
                if m:
                    out = m.group(1) + str(int(m.group(2)) * int(m.group(3))).encode()
            self._send(200, out + b"No input file specified.\n")
        elif path == "/":
            self._send(200, "<html><title>Plesk Panel</title><body>Login</body></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_GET(self):
        self._handle(b"")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self._handle(self.rfile.read(n) if n > 0 else b"")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
