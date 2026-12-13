#!/usr/bin/env python3
"""Petite Annonce moteur-prix.php categoriemoteur XSS mock.

ANNONCE_MODE:
  vuln     /annonce/moteur-prix.php?categoriemoteur=<value> echoes the value unencoded
  patched  the value is HTML-encoded
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("ANNONCE_MODE", "patched")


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
        path = unquote(self.path)
        if path == "/index.html":
            return self._send(200, "<html><title>petite annonce</title><a>>DEPOSER UNE ANNONCE<</a></html>")
        pre = "/annonce/moteur-prix.php?categoriemoteur="
        if path.startswith(pre):
            val = path[len(pre):]
            if MODE != "vuln":
                val = html.escape(val)
            return self._send(200, "<html><script>regionmoteur.value; categoriemoteur.value;</script><input value=\"%s\"></html>" % val)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
