#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# DIR645_MODE: vuln (modules returned without login), patched (login required), always (DEVICE.ACCOUNT for any module)
MODE = os.environ.get("DIR645_MODE", "patched")
ACCOUNT = ("<?xml version=\"1.0\"?><postxml><module><service>DEVICE.ACCOUNT</service>"
           "<device><account><entry><name>admin</name><password>x</password></entry></account>"
           "<name>DIR-645</name></device></module></postxml>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path != "/getcfg.php":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(200, "<?xml version=\"1.0\"?><postxml><result>Not authorized</result></postxml>", "text/xml")
        svc = form.get("SERVICES", [""])[0]
        if MODE == "always" or svc == "DEVICE.ACCOUNT":
            return self._send(200, ACCOUNT, "text/xml")
        return self._send(200, "<?xml version=\"1.0\"?><postxml></postxml>", "text/xml")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
