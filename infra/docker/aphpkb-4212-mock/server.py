#!/usr/bin/env python3
"""Andy's PHP Knowledgebase install/step5.php code injection mock.

The vulnerable installer writes install_dbuser into a PHP config file that the page includes on later requests.
The mock never runs PHP: it stores the injected value and, when it has the shape print("NOCTIS".(A-B)),
prints the computed result the way the PHP interpreter would on every later GET of step5.php.

APHPKB4212_MODE:
  vuln     step5.php stores the value; later GETs evaluate the injected print()
  patched  value is stored escaped (never evaluated)
  echo     honeypot: prints the request body / query for every path
  other    not the installer (404 on /install/step5.php)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("APHPKB4212_MODE", "patched")
DIRS = ("", "/aphpkb", "/kb", "/knowledgebase")
PRINT = re.compile(r"""^'\);print\("NOCTIS"\.\((\d+)-(\d+)\)\);//$""")
STORED = {"user": ""}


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

    def _page(self, extra=""):
        out = ""
        if MODE == "vuln":
            m = PRINT.match(STORED["user"])
            if m:
                out = "NOCTIS%d" % (int(m.group(1)) - int(m.group(2)))
        return "<html><body><h1>Andy's PHP Knowledgebase installer - Step 5</h1>%s%s</body></html>" % (out, extra)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % self.path)
        if MODE != "other" and any(path == d + "/install/step5.php" for d in DIRS):
            return self._send(200, self._page())
        return self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % body)
        path = self.path.split("?")[0]
        if MODE != "other" and any(path == d + "/install/step5.php" for d in DIRS):
            STORED["user"] = dict(parse_qsl(body, keep_blank_values=True)).get("install_dbuser", "") if MODE == "vuln" else ""
            return self._send(200, self._page())
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
