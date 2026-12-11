#!/usr/bin/env python3
# Mock for AjaXplorer < 2.6 plugins/access.ssh/checkInstall.php (CVE-2010-10013).
#   AJAXPLORER10013_MODE
#     vuln    : destServer reaches a shell — "||echo ..." is run (echo with $((a+b)) or
#               `expr a + b` is evaluated, anything else prints nothing)
#     patched : destServer is validated; the page reflects the (escaped) value only
#     blanket : 200 reflector, echoes the raw query, computes nothing
#   AJAXPLORER10013_NOEXPR=1  a minimal shell without the expr applet (only $(( )) works)
#   AJAXPLORER10013_DIR  install prefix ("" or "/ajaxplorer")
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("AJAXPLORER10013_MODE", "patched")
NOEXPR = os.environ.get("AJAXPLORER10013_NOEXPR") == "1"
DIR = os.environ.get("AJAXPLORER10013_DIR", "").rstrip("/")
SCRIPT = DIR + "/plugins/access.ssh/checkInstall.php"


def shell(cmd):
    m = re.fullmatch(r"\s*echo\s+(\w*?)\$\(\((\d+)\+(\d+)\)\)\s*", cmd)
    if m:
        return m.group(1) + str(int(m.group(2)) + int(m.group(3))) + "\n"
    m = re.fullmatch(r"\s*echo\s+(\w*?)`expr\s+(\d+)\s*\+\s*(\d+)`\s*", cmd)
    if m and not NOEXPR:
        return m.group(1) + str(int(m.group(2)) + int(m.group(3))) + "\n"
    return ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "blanket":
            self._send(200, "<html><body>" + unquote(query) + "</body></html>")
            return
        if unquote(path) != SCRIPT:
            self._send(404, "<h1>Not Found</h1>")
            return
        dest = parse_qs(query, keep_blank_values=True).get("destServer", [""])[0]
        out = "ssh: Could not resolve hostname " + html.escape(dest) + "\n"
        if MODE == "vuln" and "||" in dest:
            out += shell(dest.split("||", 1)[1])
        elif MODE == "patched":
            out = "Invalid server: " + html.escape(dest) + "\n"
        self._send(200, "<html><body><pre>" + out + "</pre></body></html>")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
