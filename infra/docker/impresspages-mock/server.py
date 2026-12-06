#!/usr/bin/env python3
"""Mock for ImpressPages CMS 1.0.12 — cm_group eval injection (CVE-2011-4932).

The vulnerable code evaluates the cm_group request parameter as PHP source, so
  /?cm_group=text_photos\\title\\Module();echo 123*456;echo&cm_name=x
runs the injected statements and their output lands in the page. Fixed in 1.0.13.

The PHP is emulated, never run: only `echo <int>*<int>;` / `echo <int>+<int>;`
statements after the `Module();` are understood.

IMPRESS_MODE: vuln | patched | reflect (page echoes the raw query, runs nothing).
IMPRESS_DIR: serve the install under a sub-directory, e.g. /impress.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IMPRESS_MODE", "patched")
BASE = os.environ.get("IMPRESS_DIR", "").rstrip("/")
LANDING = ("<html><head><title>Home</title></head><body><h1>Welcome</h1>"
           "<div id='foot'>Powered by <a href='http://www.impresspages.org'>ImpressPages CMS</a></div>")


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
        path, _, query = self.path.partition("?")
        if path not in (BASE + "/", BASE or "/"):
            return self._send(404, "<h1>Not Found</h1>")
        page = LANDING
        q = urllib.parse.unquote(query)
        if MODE == "reflect":
            page += "<pre>" + q.replace("<", "&lt;") + "</pre>"
        elif MODE == "vuln" and "cm_group=" in q:
            m = re.search(r"cm_group=[^&;]*\(\);((?:echo\s+\d+\s*[*+]\s*\d+;)+)", q)
            if m:
                for a, op, b in re.findall(r"echo\s+(\d+)\s*([*+])\s*(\d+);", m.group(1)):
                    page += str(int(a) * int(b) if op == "*" else int(a) + int(b))
        self._send(200, page + "</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
