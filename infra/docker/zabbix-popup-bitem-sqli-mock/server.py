#!/usr/bin/env python3
"""Zabbix popup_bitem.php mock. ZBX_MODE: vuln (a UNION in itemid returns the hex literal decoded), patched (itemid cast),
echo (the page prints the raw query string -> the hex stays undecoded, no token)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("ZBX_MODE", "patched")
HOME = b"<html><head><title>Zabbix</title></head><body>Zabbix 2.0.1 login</body></html>"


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
        u = urlsplit(self.path)
        if u.path == "/index.php":
            return self._send(200, HOME)
        if u.path != "/popup_bitem.php":
            return self._send(404, "Not found")
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % unquote(u.query))
        item = (parse_qs(u.query).get("itemid") or [""])[0]
        m = re.search(r"union select 1,2,3,4,5,0x([0-9a-fA-F]+),7,", item, re.I)
        if MODE == "vuln" and m:
            return self._send(200, "<html><body>Item<br>%s<br></body></html>" % bytes.fromhex(m.group(1)).decode("latin-1"))
        self._send(200, "<html><body>Item</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
