#!/usr/bin/env python3
"""NETGEAR /currentsetting.htm mock (CVE-2022-40619).

MOCK_VARIANT=rbr50 is an RBR50, which NETGEAR withdrew from the advisory.
MOCK_VARIANT=other is a model that does not ship FunJSQ (R7000P) on an old firmware."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("NETGEAR_MODE", "patched") == "vuln"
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

    def do_GET(self):
        if urlsplit(self.path).path != "/currentsetting.htm":
            return self._send(404, "Not Found")
        model = {"other": "R7000P", "rbr50": "RBR50"}.get(VARIANT, "R7000")
        version = "1.0.11.116_10.2.100" if VULN else "1.0.11.134_10.2.119"
        return self._send(200, "Firmware=V%s\r\nRegionTag=R7000_US\r\nRegion=us\r\nModel=%s\r\n"
                               "InternetConnectionStatus=Up\r\n" % (version, model), "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
