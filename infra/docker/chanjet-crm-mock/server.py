#!/usr/bin/env python3
"""Chanjet CRM mock: get_usedspace.php (CVE-2021-48008)."""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

# vuln: site_id reaches the query. patched: cast to an integer. echo: reflects the request.
MODE = os.environ.get("CHANJET_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/webservice/get_usedspace.php":
            return self._send(404, "Not Found")
        if MODE == "echo":
            return self._send(200, "<result>" + self.path + "</result>")
        sql = parse_qs(url.query).get("site_id", [""])[0]
        m = re.search(r"union all select \(md5\((\d+)\)\)", sql)
        value = hashlib.md5(m.group(1).encode()).hexdigest() if MODE == "vuln" and m else "0"
        self._send(200, "<?xml version=\"1.0\"?><response><result>%s</result></response>" % value)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
