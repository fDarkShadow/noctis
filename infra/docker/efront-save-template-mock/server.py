#!/usr/bin/env python3
"""eFront save_template.php code-injection mock. Nothing is executed or written to disk: the PHP is emulated
by matching `print 'NOCTIS'.(A*B);` and keeping the product in memory.

EFRONT_MODE:
  vuln     /efront/editor/.../save_template.php stores the template; GET returns NOCTIS<A*B>
  patched  save_template.php answers 403
  echo     honeypot: stores the template but serves its raw source (never runs it)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EFRONT_MODE", "patched")
SAVE = "/efront/editor/tiny_mce/plugins/save_template/save_template.php"
STORE = {}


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

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n).decode("latin-1")
        if self.path != SAVE:
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(403, "Forbidden")
        m = re.match(r"templateName=([A-Za-z0-9_.]+)%00&templateContent=(.*)$", data, re.S)
        if not m:
            return self._send(200, "")
        name, content = m.group(1), m.group(2)
        out = content
        e = re.search(r"print 'NOCTIS'\.\((\d+)\*(\d+)\);", content)
        if MODE == "vuln" and e:
            out = "NOCTIS%d" % (int(e.group(1)) * int(e.group(2)))
        STORE[name] = out
        self._send(200, "")

    def do_GET(self):
        p = "/efront/content/editor_templates/"
        if self.path.startswith(p) and self.path[len(p):] in STORE:
            return self._send(200, STORE[self.path[len(p):]])
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
