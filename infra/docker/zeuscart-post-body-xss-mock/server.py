#!/usr/bin/env python3
"""ZeusCart home page request input XSS mock.

ZEUSCARTXSS_MODE:
  vuln     POST / echoes the decoded body unencoded in an input attribute
  echo     reflects the decoded request line / body on every path (a generic echo server)
  patched  the body is HTML-encoded before it is echoed
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("ZEUSCARTXSS_MODE", "patched")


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
        if MODE == "echo":
            return self._send(200, "<html><pre>GET %s</pre></html>" % unquote(self.path))
        self._send(200, "<html><input name=\"q\" value=\"\"></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        data = unquote(self.rfile.read(n).decode("latin-1"))
        if MODE == "echo":
            return self._send(200, "<html><pre>POST %s %s</pre></html>" % (unquote(self.path), data))
        if self.path.rstrip("/") != "" and MODE != "echo":
            return self._send(404, "Not found")
        if MODE != "vuln":
            data = html.escape(data)
        self._send(200, "<html><input name=\"q\" value=\"%s\"></html>" % data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
