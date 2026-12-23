#!/usr/bin/env python3
"""Federated Wiki datalog plugin curl route (CVE-2019-25788)."""
import os
import json
import re
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("DATALOG_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/plugin/datalog/curl" or VARIANT == "other":
            return self._send(404, "Not Found")
        target = parse_qs(url.query).get("url", [""])[0]
        m = re.fullmatch(r"';printf %0(\d+)d 0 #", target)
        if VULN and m:
            reply = {"exit": 0, "time": 4, "stdout": int(m.group(1)), "stderr": 0}
        else:
            reply = {"exit": 2, "error": "request to http://%s failed" % target, "time": 3}
        self._send(200, json.dumps(reply, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
