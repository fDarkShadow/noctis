#!/usr/bin/env python3
"""Weaver E-cology XmlRpcServlet mock (CVE-2022-50992), reply shape from the public PoCs.

MOCK_VARIANT=catchall returns a passwd file whatever the name asked; MOCK_VARIANT=windows serves win.ini."""
import base64
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("WEAVER_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        if urlsplit(self.path).path != "/weaver/org.apache.xmlrpc.webserver.XmlRpcServlet":
            return self._send(404, "Not Found")
        if not VULN:
            return self._send(403, "Forbidden")
        m = re.search(r"<string>(.*?)</string>", body)
        name = m.group(1) if m else ""
        data = None
        if VARIANT == "catchall" or (VARIANT != "windows" and name == "/etc/passwd"):
            data = b"root:x:0:0:root:/root:/bin/bash\n"
        elif VARIANT == "windows" and name == "c:/windows/win.ini":
            data = b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
        value = "<base64>%s</base64>" % base64.b64encode(data).decode() if data else "<string></string>"
        return self._send(200, '<?xml version="1.0" encoding="UTF-8"?><methodResponse><params><param><value>%s'
                               "</value></param></params></methodResponse>" % value, "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
