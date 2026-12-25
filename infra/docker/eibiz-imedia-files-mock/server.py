#!/usr/bin/env python3
"""Eibiz i-Media Server (CVE-2020-36893/36894): vuln, patched, linux (no win.ini), catchall, other (AMF without the product)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("IMEDIA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    WEBXML = "<?xml version='1.0'?><web-app><servlet-class>flex.messaging.MessageBrokerServlet</servlet-class></web-app>"
    WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "catchall":
            self._send(200, self.WEBXML + self.WININI)
        elif url.path == "/":
            self._send(200, "<title>%s</title>" % ("Some console" if MODE == "other" else "i-Media Server Digital Signage"))
        elif url.path == "/dlibrary/null" and MODE in ("vuln", "linux"):
            if url.query.endswith("WEB-INF/web.xml"):
                self._send(200, self.WEBXML, "application/octet-stream")
            elif url.query.endswith("windows/win.ini") and MODE == "vuln":
                self._send(200, self.WININI, "application/octet-stream")
            else:
                self._send(404, "Not found")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "catchall":
            self._send(200, "ok")
        elif urlsplit(self.path).path == "/messagebroker/amf" and MODE in ("vuln", "other"):
            self._send(200, b"\x00\x03\x00\x00\x00\x00", "application/x-amf")
        else:
            self._send(401, "Login required")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
