#!/usr/bin/env python3
"""WordPress ToolsPack plugin backdoor mock (ToolsPack.php?e=<base64 PHP>).

The mock never runs PHP or a shell: it base64-decodes e and recognises the benign arithmetic code the feed sends
(system('echo NOCTIS$((A-B))'); and system('echo NOCTIS`expr A - B`');), printing the computed value as the shell
would.

TOOLSPACK_MODE:
  vuln     the backdoor runs the injected code
  patched  ToolsPack.php answers 404
  expr     like vuln, but the shell has no $((..)) arithmetic: only the `expr` form works
  echo     honeypot: prints the decoded e value (and the URL) for every path
TOOLSPACK_DIR  install folder, default "/wordpress" ("" = web root); other paths answer 404 (echo answers everywhere).
"""
import base64
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("TOOLSPACK_MODE", "patched")
DIR = os.environ.get("TOOLSPACK_DIR", "/wordpress")
PATH = DIR + "/wp-content/plugins/ToolsPack/ToolsPack.php"

ARITH = re.compile(r"^system\('echo NOCTIS\$\(\((\d+)-(\d+)\)\)'\);\s*$")
EXPR = re.compile(r"^system\('echo NOCTIS`expr (\d+) - (\d+)`'\);\s*$")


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
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        try:
            code = base64.b64decode(params.get("e", "")).decode("latin-1")
        except Exception:
            code = ""
        if MODE == "echo":
            self._send(200, "<html><body>%s %s</body></html>" % (html.escape(code), html.escape(self.path)))
            return
        if parts.path != PATH or MODE == "patched":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        out = ""
        a = ARITH.match(code) if MODE != "expr" else None
        e = EXPR.match(code)
        if a:
            out = "NOCTIS%d" % (int(a.group(1)) - int(a.group(2)))
        elif e:
            out = "NOCTIS%d" % (int(e.group(1)) - int(e.group(2)))
        self._send(200, out)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
