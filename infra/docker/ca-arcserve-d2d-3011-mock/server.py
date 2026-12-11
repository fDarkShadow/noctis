#!/usr/bin/env python3
# Mock for CVE-2011-3011 — CA ARCserve D2D unauthenticated GWT-RPC getLocalHost.
#
# D2D_MODE
#   vuln    : root page carries the D2D banner; POST /contents/service/homepage with
#             getLocalHost returns //OK + host record; other methods answer //EX.
#   patched : same root page, the endpoint answers 403.
#   blanket : every POST to the endpoint returns the host record — the control must suppress it.
#   nofp    : endpoint works but the root page is not D2D — must not be reported.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("D2D_MODE", "patched")
RECORD = '//OK[7,6,5,4,3,2,1,["com.ca.arcflash.webservice.data.D2DHost","user","password","hostName","uuid"]],0,5]'
ROOT_D2D = "<html><head><title>CA ARCserve D2D</title></head><body><h1>>CA ARCserve D2D</h1></body></html>"
ROOT_OTHER = "<html><head><title>Generic server</title></head><body>It works</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            self._send(200, ROOT_OTHER if MODE == "nofp" else ROOT_D2D)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode("latin-1")
        if self.path != "/contents/service/homepage" or MODE == "patched":
            self._send(403 if MODE == "patched" else 404, "Forbidden")
        elif MODE == "blanket" or "|getLocalHost|" in body:
            self._send(200, RECORD, "application/json")
        else:
            self._send(200, '//EX[2,1,["java.lang.Exception/1"],0,5]', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
