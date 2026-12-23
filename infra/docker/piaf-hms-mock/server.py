#!/usr/bin/env python3
import json, os, re, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PIAF_MODE", "patched")

def product(text):
    m = re.search(r"CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\)", text)
    return "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else None

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if MODE == "other" or url.path != "/hotel/ec.php":
            return self._send(404, "Not found")
        ext = urllib.parse.parse_qs(url.query).get("Ext", [""])[0]
        name = product(ext) if MODE == "vuln" else None
        row = "<TR><TD><FONT face=verdana,sans-serif>%s</TD><TD>0</TD></TR>\n" % name if name else ""
        self._send(200, "<title>PIAF Hospitality Management System</title><TABLE>\n" + row + "</TABLE>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
