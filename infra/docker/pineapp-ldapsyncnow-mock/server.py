#!/usr/bin/env python3
"""PineApp Mail-SeCure ldapsyncnow.php command injection mock (no CVE).

PINEAPP_MODE:
  vuln     /admin/ldapsyncnow.php?shell_command=<cmd> runs <cmd> in a tiny shell simulator (echo with $((a+b)) written to
           ./file, rm ./file); /admin/<file> serves files written that way. Output of the command is not returned.
  patched  the landing page names PineApp but the script ignores shell_command.
  reflect  a device that creates files holding the raw, unevaluated text after the echo.
  nofp     vulnerable behaviour but the landing page does not mention PineApp (feed must stay silent).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PINEAPP_MODE", "patched")
FILES = {}


def run(cmd):
    cmd = cmd.strip()
    m = re.match(r"^echo (.*)>\./([A-Za-z0-9.]+);$", cmd)
    if m:
        text = m.group(1)
        if MODE != "reflect":
            text = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)", lambda x: str(int(x.group(1)) + int(x.group(2))), text)
        FILES[m.group(2)] = text
        return
    m = re.match(r"^rm \./([A-Za-z0-9.]+);$", cmd)
    if m:
        FILES.pop(m.group(1), None)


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
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        if parts.path == "/":
            title = "Mail" if MODE == "nofp" else "PineApp Mail-SeCure"
            self._send(200, "<html><head><title>%s</title></head><body>Login</body></html>" % title)
        elif parts.path == "/admin/ldapsyncnow.php":
            if MODE != "patched":
                run(q.get("shell_command", [""])[0])
            self._send(200, "<html><body>sync</body></html>")
        elif parts.path.startswith("/admin/") and parts.path[7:] in FILES:
            self._send(200, FILES[parts.path[7:]] + "\n", "text/plain")
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
