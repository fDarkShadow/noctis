#!/usr/bin/env python3
"""Traq plugin-editor code-injection mock. Nothing is executed: stored plugin code is emulated by matching
`print"NOCTIS".(A*B);die;`; the stored plugins live in memory only.

TRAQ_MODE:
  vuln     /traq/admincp/plugins.php?newhook stores the plugin; index.php prints NOCTIS<A*B> until it is removed
  patched  the plugin editor answers 403
  echo     honeypot: stores the plugin and prints its raw code in the page (never evaluates it)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TRAQ_MODE", "patched")
PLUGINS = {}
CODE = re.compile(r'^print"NOCTIS"\.\((\d+)\*(\d+)\);die;$')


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
        if self.path != "/traq/admincp/plugins.php?newhook":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(403, "Forbidden")
        m = re.match(r"plugin_id=(\d+)&title=1&execorder=0&hook=template_footer&code=(.*)$", data, re.S)
        if m:
            PLUGINS[m.group(1)] = m.group(2)
        self._send(200, "<html><body>Plugin saved</body></html>")

    def do_GET(self):
        if self.path == "/traq/index.php":
            out = ""
            for code in PLUGINS.values():
                e = CODE.match(code)
                if MODE == "vuln" and e:
                    out += "NOCTIS%d" % (int(e.group(1)) * int(e.group(2)))
                elif MODE == "echo":
                    out += code
            return self._send(200, "<html><body>Powered by Traq %s</body></html>" % out)
        m = re.match(r"^/traq/admincp/plugins\.php\?remove&plugin=(\d+)$", self.path)
        if m:
            PLUGINS.pop(m.group(1), None)
            return self._send(200, "<html><body>Plugin removed</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
