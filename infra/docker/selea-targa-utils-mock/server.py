#!/usr/bin/env python3
"""Selea Targa utils.php mock (CVE-2021-47728). Commands are never run: only $((a*b)) is computed.

vuln      addr is evaluated without a login.
authvuln  addr is evaluated behind Basic auth admin / noctis-mock-pass.
patched   addr is echoed back untouched.
other     the same flaw on a server that is not Selea (must stay clean).
"""
import os
import re
from email.parser import BytesParser
from email.policy import default
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("SELEA_UTILS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def version_string(self):
        return "Apache" if MODE == "other" else "selea_httpd"

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            return self._send(200, "<html><head><title>%s</title></head></html>" % ("Login" if MODE == "other" else "Selea Targa"))
        if url.path != "/cgi-bin/utils.php":
            return self._send(404, "Not found")
        if MODE == "authvuln" and self.headers.get("Authorization") != "Basic YWRtaW46bm9jdGlzLW1vY2stcGFzcw==":
            return self._send(401, "Unauthorized")
        addr = parse_qs(url.query).get("addr", [""])[0]
        if MODE != "patched":
            addr = re.sub(r"\$\(\((\d+)\*(\d+)\)\)", lambda m: str(int(m.group(1)) * int(m.group(2))), addr)
        self._send(200, "nc: bad address '%s'" % addr, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
