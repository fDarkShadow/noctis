#!/usr/bin/env python3
"""SuiteCRM export SQL injection CVE-2022-50589: vuln, patched, slow (always late), other."""
import os
import re
import time
from urllib.parse import parse_qs, urlparse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SUITECRM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        q = parse_qs(url.query)
        if q.get("action") == ["Login"]:
            return self._send(200, "<p>Welcome</p>" if MODE == "other" else "<p>Supercharged by SuiteCRM</p>")
        if q.get("entryPoint") != ["export"] or MODE == "patched":
            return self._send(200, "")
        m = re.search(r"\\,\) OR \(SELECT \* FROM \(SELECT SLEEP\((\d)\)\)x\)=1-- -$", q.get("uid", [""])[0])
        if m:
            time.sleep(6 if MODE == "slow" else int(m.group(1)))
        self._send(200, '"First Name","Last Name","ID"\n', "text/comma-separated-values")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
