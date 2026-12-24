#!/usr/bin/env python3
"""Obi08 Enrollment System mock (CVE-2024-58276).

ENROLL_MODE
  vuln     /get_subject.php evaluates a UNION SELECT of CONCAT(0x6e6374,<a>*7) with 6 columns
  patched  the keyword is bound: it is only echoed back in the search field
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("ENROLL_MODE", "patched")
COL = re.compile(r"CONCAT\(0x6e6374,(\d+)\*7\)")


def page(keyword="", rows=""):
    return ('<html><head><title>Subject Data</title></head><body><h1>Subject List</h1><form method="post">'
            '<input type="text" name="keyword" id="keyword" value="%s"></form>%s</body></html>'
            % (html.escape(keyword), "<table>%s</table>" % rows if rows else "<p>No subject found.</p>"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path.split("?")[0] == "/get_subject.php":
            return self._send(200, page())
        self._send(404, "Not Found")

    def do_POST(self):
        if self.path.split("?")[0] != "/get_subject.php":
            return self._send(404, "Not Found")
        n = int(self.headers.get("Content-Length") or 0)
        kw = (parse_qs(self.rfile.read(n).decode()).get("keyword") or [""])[0]
        cols = COL.findall(kw)
        rows = ""
        if MODE == "vuln" and "' UNION SELECT " in kw and len(cols) == 6:
            v = "nct%d" % (int(cols[0]) * 7)
            rows = "<tr><td>1</td><td>%s</td><td>%s</td></tr>" % (v, v)
        self._send(200, page(kw, rows))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
