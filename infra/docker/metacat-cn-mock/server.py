#!/usr/bin/env python3
"""Metacat DataONE CN object list (CVE-2026-48528).

METACAT_MODE: vuln (nodeId concatenated) | patched (parameterized)
METACAT_VARIANT: "" | echo (error quoting the raw request) | knb (servlet context /knb)
"""
import os
import re
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("METACAT_MODE", "patched") == "vuln"
VARIANT = os.environ.get("METACAT_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        context = "/knb" if VARIANT == "knb" else "/metacat"
        if url.path != context + "/d1/cn/v2/object":
            return self._send(404, "Not found", "text/html")
        node = parse_qs(url.query).get("nodeId", [""])[0]
        if VARIANT == "echo":
            return self._send(500, "invalid input syntax for integer: %s" % self.path)
        match = re.match(r"^x' AND 1=CAST\(\('noc'\|\|'tis'\|\|CAST\((\d+)\*(\d+) AS text\)\) AS integer\)-- $", node)
        if VULN and match:
            value = int(match[1]) * int(match[2])
            return self._send(500, '<?xml version="1.0" encoding="UTF-8"?><error detailCode="1580" errorCode="500" '
                              'name="ServiceFailure"><description>Error querying system metadata: ERROR: invalid input '
                              'syntax for type integer: "noctis%d"</description></error>' % value, "text/xml")
        self._send(200, '<?xml version="1.0" encoding="UTF-8"?><objectList count="0" start="0" total="0"/>', "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
