#!/usr/bin/env python3
"""St. Joe ERP mock (CVE-2024-13979). STJOE_MODE: vuln | patched (DWR call needs a session) | reflect (echoes the request)."""
import os
import re
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("STJOE_MODE", "patched")
DWR = "/erp/dwr/call/plaincall/SingleRowQueryConvertor.queryForString.dwr"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if self.path != DWR:
            self._send(404, "Not found")
            return
        if MODE == "reflect":
            self._send(200, "dwr.engine " + unquote(body), "text/javascript")
            return
        if MODE != "vuln":
            msg = "Session required"
        else:
            word = "".join(chr(int(n)) for n in re.findall(r"CHR\((\d+)\)", unquote(body)))
            msg = "ORA-31011: XML parsing failed LPX-00110: Warning: invalid QName \\\"%s\\\" (not a Name)" % word.strip("<>")
        self._send(200, '//#DWR-REPLY\ndwr.engine._remoteHandleException("0","0",{message:"%s"});\n' % msg, "text/javascript")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
