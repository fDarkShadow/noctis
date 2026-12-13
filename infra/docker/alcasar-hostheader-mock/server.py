#!/usr/bin/env python3
"""ALCASAR index.php Host header command injection mock.

Pure simulation (no subprocess): the landing page has the "<title>ALCASAR" marker. In vuln mode a
Host header of the form "<host>mailto:<x>;<cmd>;#" runs the commands of the injected part: `echo`
with $((a+b)) arithmetic expansion and `id`; their output is part of the page.

ALCASAR_MODE
  vuln     the injected commands run and their output appears in the page.
  patched  the Host header is ignored.
  echo     not this bug: the page names ALCASAR and reflects the Host header verbatim (the
           unexpanded $((a+b)) text must not count).
ALCASAR_DIR: install folder, default "" (web root); other paths answer 404.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ALCASAR_MODE", "patched")
DIR = os.environ.get("ALCASAR_DIR", "").rstrip("/")
ARITH = re.compile(r"\$\(\(\s*(-?\d+)\s*([-+*])\s*(-?\d+)\s*\)\)")
PAGE = "<html><head><title>ALCASAR - Authentication</title></head><body>%s</body></html>"


def run(injected):
    out = []
    for cmd in injected.split(";"):
        cmd = cmd.strip()
        if cmd == "id":
            out.append("uid=48(apache) gid=48(apache)")
        elif cmd.startswith("echo "):
            def calc(m):
                a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
                return str(a + b if op == "+" else a - b if op == "-" else a * b)
            out.append(ARITH.sub(calc, cmd[5:]))
    return "\n".join(out)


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
        if self.path.split("?")[0] != DIR + "/index.php":
            self._send(404, "Not found")
            return
        host = self.headers.get("Host", "")
        extra = ""
        if MODE == "vuln" and "mailto:" in host and ";" in host:
            injected = host.split("mailto:", 1)[1].split(";", 1)[1]
            injected = injected.rsplit("#", 1)[0] if "#" in injected else injected
            extra = "<pre>%s</pre>" % html.escape(run(injected))
        elif MODE == "echo":
            extra = "<p>%s</p>" % html.escape(host)
        self._send(200, PAGE % extra)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
