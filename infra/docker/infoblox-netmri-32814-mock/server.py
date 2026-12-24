#!/usr/bin/env python3
"""Infoblox NetMRI CVE-2025-32814 mock: skipjackUsername in the login page URL.

vuln     evaluates the injected updatexml(rand(),concat(CHAR(126),a*b,CHAR(126)),null) and shows the XPATH error
patched  shows the login page whatever the parameter holds
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("NETMRI_MODE", "patched") == "vuln"
LOGIN = "<html><head><title>NetMRI Login</title></head><body>Infoblox NetMRI Appliance</body></html>"
SINK = re.compile(r'^admin" AND updatexml\(rand\(\),concat\(CHAR\(126\),(\d+)\*(\d+),CHAR\(126\)\),null\)--"$')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/netmri/config/userAdmin/login.tdf":
            return self._send(404, "Not found")
        user = parse_qs(url.query).get("skipjackUsername", [""])[0]
        m = SINK.match(user)
        if VULN_MODE and m:
            product = int(m.group(1)) * int(m.group(2))
            return self._send(500, "<pre>Mysql2::Error: XPATH syntax error: &#39;~%d~&#39;</pre>" % product)
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
