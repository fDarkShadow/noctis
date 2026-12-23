#!/usr/bin/env python3
"""WordPress Survey & Poll wp_sap cookie mock (CVE-2021-47941).

SAP_MODE:
  vuln     the UNION in the cookie runs: the computed marker appears in sss_params
  patched  a cookie holding anything but letters and digits is ignored
  echo     honeypot: prints the decoded cookie back inside a fake sss_params, nothing is computed
"""
import os
import re
from urllib.parse import unquote, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SAP_MODE", "patched")
UNION = re.compile(r"UNION ALL SELECT 1,2,3,4,5,6,7,8,9,CONCAT\(0x6e63,(\d+)\*(\d+)\),11#")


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
        if urlsplit(self.path).path != "/":
            self._send(404, "Not Found")
            return
        cookie = unquote(self.headers.get("Cookie", ""))
        data = ""
        m = UNION.search(cookie)
        if MODE == "vuln" and m:
            data = "nc%d" % (int(m.group(1)) * int(m.group(2)))
        elif MODE == "echo":
            data = cookie
        script = '<script>var sss_params = {"survey_options":"%s"};</script>' % data if data else ""
        self._send(200, "<html><head><title>Blog</title>%s</head><body></body></html>" % script)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
