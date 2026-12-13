#!/usr/bin/env python3
# Mock for Cisco ASA SSL VPN /CSCOSSLC/config-auth — CVE-2014-3398 version disclosure.
#
# Env CISCO_ASA_3398_MODE:
#   vuln     GET /CSCOSSLC/config-auth answers the "VPN Server internal error" XML
#            with the software version; other paths 404.
#   blanket  tarpit: every path answers that same XML (control must reject it).
#   patched  (default) /CSCOSSLC/config-auth answers 404 like any other path.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CISCO_ASA_3398_MODE", "patched")
XML = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<config-auth client="vpn" type="complete"><version who="sg">9.1(5)</version>'
    '<error id="98" param1="" param2="">VPN Server internal error</error></config-auth>'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "blanket" or (MODE == "vuln" and path == "/CSCOSSLC/config-auth"):
            self._send(200, XML, "text/xml")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
