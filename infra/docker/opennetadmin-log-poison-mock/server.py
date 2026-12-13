#!/usr/bin/env python3
"""OpenNetAdmin dcm.php add_module log-poisoning mock.

The vulnerable dcm.php appends the module description to the application log and includes that log as PHP when
a module is loaded. This mock keeps the logged text and emulates the only PHP the check sends,
<?php echo 'NOCTIS'.(A*B) ?>, by computing the product itself (no code is executed).

ONA_LOG_MODE:
  vuln     add_module logs the description ("Module ADDED"), loading a module prints NOCTIS<A*B>
  patched  add_module is refused
  echo     honeypot: add_module answers "Module ADDED <desc>" but loading a module only shows the raw log text
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ONA_LOG_MODE", "patched")
EXPR = re.compile(r"echo\s+'NOCTIS'\s*\.\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)")
LOG = []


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
        u = urlsplit(self.path)
        if u.path == "/":
            return self._send(200, "<html><head><title>OpenNetAdmin :: Welcome</title></head><body>ONA</body></html>")
        if u.path == "/dcm.php" and "module" in parse_qs(u.query):
            if MODE == "patched":
                return self._send(403, "Forbidden")
            if MODE == "echo":
                return self._send(200, "\n".join(LOG))
            out = []
            for line in LOG:
                m = EXPR.search(line)
                out.append("NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else "")
            return self._send(200, "\n".join(out))
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if urlsplit(self.path).path != "/dcm.php" or form.get("module") != ["add_module"]:
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(403, "Forbidden")
        desc = form.get("options[desc]", [""])[0]
        LOG.append(desc)
        self._send(200, "Module ADDED: %s" % desc)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
