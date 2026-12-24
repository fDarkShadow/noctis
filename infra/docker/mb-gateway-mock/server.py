#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("MBGATEWAY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        if ct: self.send_header("Content-Type", ct)
        for k, v in headers: self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            self._send(404, "Not found")
        elif MODE == "vuln":
            rows = [("Gateway Modbus ID", "255 (0xFF)"), ("Module Name", "Modbus Gateway 1"),
                    ("Booter Version", "5.0.53"), ("OS Version", "1.0.597")]
            table = "".join("<tr><td align=right>%s:</td><td><b>%s</b></td></tr>" % r for r in rows)
            self._send(200, '<html><head><title>Modbus Gateway</title></head><body><h1>MB-Gateway by '
                            '<a href="http://www.automationdirect.com">Automation Direct.com</a></h1><table>%s</table></body></html>' % table)
        elif MODE == "other":
            self._send(200, "<html><head><title>Modbus Gateway</title></head><body>Gateway Modbus ID: 1 OS Version: 2.0</body></html>")
        else:
            self._send(401, "Unauthorized", headers=[("WWW-Authenticate", 'Basic realm="gateway"')])


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
