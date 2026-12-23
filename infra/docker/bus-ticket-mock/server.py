#!/usr/bin/env python3
import json, os, re, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BUSTICKET_MODE", "patched")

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
        self._send(404, "Not found")

    def do_POST(self):
        busid = urllib.parse.parse_qs(self._body().decode("latin-1")).get("busid", [""])[0]
        if MODE == "other" or self.path != "/bus_info.php":
            return self._send(404, "Not found")
        name = product(busid) if MODE == "vuln" else None
        # "patched" casts busid to an integer: the payload becomes id 0 and matches no bus.
        row = "<h5 class='card-title'>%s</h5>" % name if name else ""
        self._send(200, "<div>" + row + "</div>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
