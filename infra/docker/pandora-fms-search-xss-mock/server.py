#!/usr/bin/env python3
"""Pandora FMS estado_agente search-parameter XSS mock (no CVE).

PSX_MODE
  vuln      the estado_agente view reflects search unescaped; other views do not reflect it
  patched   search is HTML-escaped
  catchall  every request reflects search unescaped (the absent-view control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PSX_MODE", "patched")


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
        q = parse_qs(u.query)
        search = q.get("search", [""])[0]
        if MODE == "catchall":
            return self._send(200, '<html><input value="' + search + '"></html>')
        if u.path == "/pandora_console/index.php" and q.get("sec2") == ["operation/agentes/estado_agente"]:
            shown = search if MODE == "vuln" else html.escape(search)
            return self._send(200, '<html><input name="search" value="' + shown + '"></html>')
        self._send(200, "<html>Unknown view</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
