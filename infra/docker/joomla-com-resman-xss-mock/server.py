#!/usr/bin/env python3
"""Joomla! com_resman city-parameter XSS mock (no CVE).

JRX_MODE
  vuln      option=com_resman&task=list reflects city unescaped after a ";" ; other components do not reflect it
  patched   city is HTML-escaped
  catchall  every request reflects city unescaped (the absent-component control must keep it clean)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JRX_MODE", "patched")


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
        city = q.get("city", [""])[0]
        if MODE == "catchall":
            return self._send(200, "<html>city=;" + city + "</html>")
        if u.path == "/index.php" and q.get("option") == ["com_resman"] and q.get("task") == ["list"]:
            shown = city if MODE == "vuln" else html.escape(city)
            return self._send(200, "<html><script>var c=;" + shown + "</script></html>")
        self._send(200, "<html>Component not found</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
