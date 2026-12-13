#!/usr/bin/env python3
"""Joomla! com_morfeoshow gallery view UNION SQL injection mock (no CVE).

MORFEO_MODE
  vuln     idm is pasted into a query; `union select 1,2,concat(0x<hex>)` prints the decoded text
  patched  idm is cast to an integer, nothing injectable
  echo     catch-all: prints the whole URL in every page, evaluates nothing
MORFEO_DIR     install folder, default "" (web root); other paths answer 404 (echo answers everywhere)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MORFEO_MODE", "patched")
DIR = os.environ.get("MORFEO_DIR", "").rstrip("/")
UNION = re.compile(r"union\s+select\s+1,\s*2,\s*concat\(0x([0-9a-fA-F]+)\)", re.I)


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
        if MODE == "echo":
            return self._send(200, "<html>" + html.escape(unquote(self.path)) + "</html>")
        if u.path != DIR + "/index.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        if q.get("option", [""])[0] != "com_morfeoshow":
            return self._send(200, "<html>Joomla!</html>")
        ident = q.get("idm", [""])[0]
        name = "No clan found"
        if MODE == "vuln":
            m = UNION.search(ident)
            if m:
                name = bytes.fromhex(m.group(1)).decode("latin-1")
        self._send(200, "<html><h1>Gallery</h1><div class=\"gallery\">%s</div></html>" % html.escape(name))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
