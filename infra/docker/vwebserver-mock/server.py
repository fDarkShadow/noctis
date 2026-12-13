#!/usr/bin/env python3
# Mock for the trailing-"%20" ASP/PHP source disclosure (CVE-2001-1248, CVE-2007-3407).
# VWEB_MODE:
#   vuln        /index.php%20 returns the PHP source as text, /default.asp%20 returns the
#               ASP source as text (both "executed" without the suffix)
#   vuln_octet  /default.asp%20 returns application/octet-stream (vWebServer behaviour)
#   vuln_asp    /index.asp%20 returns "<% ... %>" source as text (second ASP name)
#   patched     the encoded-space paths 404
#   honeypot    the same PHP/ASP source for every path (control must reject it)
#   download    every .php/.asp path is an octet-stream download, with or without %20
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VWEB_MODE", "patched")
PHP = b"<?php\n$db = 'secret';\necho 'hello';\n?>\n"
ASP = b"<%\nDim conn\nSet conn = Server.CreateObject(\"ADODB.Connection\")\nResponse.Write \"hello\"\n%>\n"
SCRIPTS = ("/index.php", "/default.asp", "/index.asp", "/home.asp", "/main.asp")


class Handler(BaseHTTPRequestHandler):
    server_version = "vWebServer/1.2"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1]
        base = raw[:-3] if raw.endswith("%20") else raw
        src = PHP if base.endswith(".php") else ASP
        if base in SCRIPTS or MODE == "honeypot":
            if MODE == "honeypot" and raw.startswith("/"):
                return self._send(200, src, "text/plain")
            if MODE == "download":
                return self._send(200, src, "application/octet-stream")
            if raw.endswith("%20"):
                if MODE == "vuln" and base in ("/index.php", "/default.asp"):
                    return self._send(200, src, "text/plain")
                if MODE == "vuln_octet" and base == "/default.asp":
                    return self._send(200, b"\x00binary-asp", "application/octet-stream")
                if MODE == "vuln_asp" and base == "/index.asp":
                    return self._send(200, src, "text/plain")
                return self._send(404, b"Not found")
            return self._send(200, b"hello")
        self._send(404, b"Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
