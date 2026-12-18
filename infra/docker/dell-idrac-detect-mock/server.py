#!/usr/bin/env python3
"""Dell iDRAC 9 detection mock.

IDR_MODE:
  vuln     iDRAC 9 REST GUI: personality json with app_name, bmc info with FwVer / ServerGen
  patched  generic 404 on every path
  echo     every path answers 200 JSON and reflects the path (no iDRAC marker: must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("IDR_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        ct = "application/json"
        if MODE == "echo":
            code, body = 200, '{"path": "%s"}' % path
        elif MODE == "vuln" and path == "/restgui/locale/personality/personality_en.json":
            code, body = 200, '{"app_name": "Integrated Remote Access Controller 9"}'
        elif MODE == "vuln" and path == "/sysmgmt/2015/bmc/info":
            code, body = 200, '{"Attributes": {"FwVer": "6.10.30.00", "ServerGen": "14G"}}'
        else:
            code, body, ct = 404, "Not found", "text/plain"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
