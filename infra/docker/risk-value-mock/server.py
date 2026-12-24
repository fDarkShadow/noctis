#!/usr/bin/env python3
"""Systemic Risk Value mock (CVE-2025-26137). RISKVALUE_MODE: vuln | patched | other | catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("RISKVALUE_MODE", "patched")
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            title = "Reports" if MODE == "other" else "RiskValue - Login"
            self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        elif url.path == "/GetFile.aspx":
            target = parse_qs(url.query).get("ReportUrl", [""])[0].replace("/", "\\").lower()
            found = target.endswith("windows\\win.ini")
            if MODE == "catchall" or (MODE in ("vuln", "other") and found):
                self._send(200, WIN_INI, "application/octet-stream")
            elif MODE == "patched":
                self._send(302, "")
            else:
                self._send(404, "Not found")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
