#!/usr/bin/env python3
"""AEM Forms /adminui/debug. Modes: vuln, patched (redirect to login), echo, lc (vulnerable under /lc only), filter (login filter in front)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import re
from urllib.parse import unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("AEMFORMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")


class Aem(Handler):
    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<pre>%s</pre>" % unquote(url.query))
            return
        base = "/lc" if MODE == "lc" else ""
        m = re.fullmatch(r"debug=command&expression='(\w+)'\+'(\w+)'", unquote(url.query))
        path = url.path
        if path.endswith(";login."):
            path = path[: -len(";login.")]
        elif MODE == "filter":
            path = ""
        if MODE != "patched" and path == base + "/adminui/debug" and m:
            self._send(200, m.group(1) + m.group(2), "text/plain")
        elif url.path.startswith("/adminui/") and MODE == "patched":
            self.send_response(302)
            self.send_header("Location", "/um/login")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Aem, HTTPServer)
