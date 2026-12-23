#!/usr/bin/env python3
"""D-Link DIR-820LW web interface: getmisc device information and the mydlink dispatcher (CVE-2026-151073).

DIR820_MODE: vuln (runs a wget placed in api_page) | patched (never runs it)
DIR820_MODEL / DIR820_HW / DIR820_VERSION: what getmisc announces
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("DIR820_MODE", "patched") == "vuln"
MODEL = os.environ.get("DIR820_MODEL", "DIR-820LW")
HW = os.environ.get("DIR820_HW", "A1")
VERSION = os.environ.get("DIR820_VERSION", "1.01")
WGET = re.compile(r"^\$\(wget\$\{IFS\}-q\$\{IFS\}-O\$\{IFS\}/dev/null\$\{IFS\}(http://.+)\)$")


class Handler(BaseHTTPRequestHandler):
    server_version = "jjhttpd"
    sys_version = "v0.1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if urlsplit(self.path).path == "/misc.ccp" and b"action=getmisc" in data:
            fields = "".join("<%s><![CDATA[%s]]></%s>" % (k, v, k)
                             for k, v in (("model", MODEL), ("hw_version", HW), ("version", VERSION)))
            return self._send(200, '<?xml version="1.0"?><root><misc>%s</misc></root>' % fields, "text/xml")
        self._send(404, "Not found")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/mydlink/get_Email.asp":
            params = dict(p.split("=", 1) for p in url.query.split("&") if "=" in p)
            m = WGET.match(unquote(params.get("api_page", "")))
            if VULN and params.get("api_name") == "login" and m:
                try:
                    # the shell expands the empty $() before wget sees the URL
                    urllib.request.urlopen(m.group(1).replace("$()", ""), timeout=5).read()
                except OSError:
                    pass
            return self._send(200, "fail")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
