#!/usr/bin/env python3
"""Tickets CAD 3.30A mock: nearby.php (CVE-2018-25399) and city_graph.php (CVE-2018-25403).

TCAD_MODE=vuln computes the EXTRACTVALUE() argument and returns the MySQL error like the real page;
patched answers a normal page; MODE=reflect echoes the request without evaluating it.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("TCAD_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")
PREFIX = os.environ.get("TCAD_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query, keep_blank_values=True)
        if url.path == PREFIX + "/nearby.php":
            value = q.get("tick_lng", [""])[0]
        elif url.path == PREFIX + "/city_graph.php":
            value = q.get("p1", [""])[0]
        else:
            return self._send(404, "Not found")
        if MODE == "reflect":
            return self._send(200, "<html>You asked for " + value + "</html>")
        m = re.search(r"EXTRACTVALUE\(1,CONCAT\(0x7e,(\d+)\*(\d+)\)\)", value)
        if VULN and m:
            product = int(m.group(1)) * int(m.group(2))
            return self._send(200, "<FONT CLASS=\"warn\">An error occured in function 'SELECT ...': 'mysql_query() failed'<BR />"
                              f" Additional info: '<B>XPATH syntax error: '~{product}'</B>'</FONT>")
        self._send(200, "<html><head><title>Tickets 3.30A</title></head><body>No incidents</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
