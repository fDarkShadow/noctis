#!/usr/bin/env python3
"""Eyes Of Network (EON) web interface detection mock (no CVE).

GET /login.php, /css/menu.css, /README.md, /eonapi/getApiKey

EOND_MODE
  vuln     login page + version in /css/menu.css + eonapi version
  readme   login page (tagline marker only) + version only in /README.md
  patched  nothing served (404)
  echo     every path returns the login page (control must suppress it)
  partial  200 login.php without any marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EOND_MODE", "patched")
LOGIN = '<html><head><title>EyesOfNetwork</title></head><body><a href="http://www.eyesofnetwork.com" target="_blank">EyesOfNetwork</a></body></html>'
LOGIN_TAG = "<html><body><h1> Network and system Monitoring solution </h1></body></html>"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, LOGIN)
        if MODE == "vuln":
            if path == "/login.php":
                return self._send(200, LOGIN)
            if path == "/css/menu.css":
                return self._send(200, "/* # VERSION 5.3 */\nbody {}")
            if path == "/eonapi/getApiKey":
                return self._send(200, '{"api_version": "2.4", "result": "ok"}')
        if MODE == "readme":
            if path == "/login.php":
                return self._send(200, LOGIN_TAG)
            if path == "/README.md":
                return self._send(200, "EyesOfNetwork web interface 5.1\n")
        if MODE == "partial" and path == "/login.php":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
