#!/usr/bin/env python3
"""Moxa EDR-G903 secure router web interface detected mock (no CVE).

GET /Login.asp

MOXA_G903_MODE
  vuln     the page carries the markers (ProjectModel = 1)
  vuln2    the page names the model in the ">EDR-G903<" cell (ProjectModel = 3)
  other    another EDR model: title and labels but neither G903 marker (FP guard)
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MOXA_G903_MODE", "patched")


def page(model_js, cell=""):
    return ("<HTML><HEAD><TITLE>Moxa EDR</TITLE></HEAD><BODY><script>var ProjectModel = %s;</script>"
            "<form method=\"post\" action=\"/Login.asp\">Moxa EtherDevice Secure Router %s"
            "Username :<input name=\"Username\">Password :<input name=\"Password\"></form></BODY></HTML>" % (model_js, cell))


PAGE = page(1)
PAGE2 = page(3, "<td>EDR-G903</td>")
OTHER = page(3)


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
            return self._send(200, PAGE)
        if path == "/Login.asp":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "vuln2":
                return self._send(200, PAGE2)
            if MODE == "other":
                return self._send(200, OTHER)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
