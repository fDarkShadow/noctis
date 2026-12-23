#!/usr/bin/env python3
"""HP LEDM ProductConfigDyn.xml (CVE-2026-13753). MOCK_VARIANT=other serves an OfficeJet."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("HP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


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
        if self.path != "/DevMgmt/ProductConfigDyn.xml":
            return self._send(404, "Not found")
        model = "HP OfficeJet 8010 series" if VARIANT == "other" else "HP DeskJet 2800 series"
        firmware = "TBP1CN2612AR" if VULN else "TBP1CN2629AR"
        ns = "http://www.hp.com/schemas/imaging/con"
        self._send(200, (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<prdcfgdyn:ProductConfigDyn xmlns:dd="{ns}/dictionaries/1.0/" '
            f'xmlns:prdcfgdyn="{ns}/ledm/productconfigdyn/2007/11/05">'
            "<dd:Version><dd:Revision>SVN-IPG-LEDM.119</dd:Revision></dd:Version>"
            "<prdcfgdyn:ProductInformation>"
            f"<dd:Version><dd:Revision>{firmware}</dd:Revision><dd:Date>2026-03-20</dd:Date></dd:Version>"
            f"<dd:MakeAndModel>{model}</dd:MakeAndModel>"
            "</prdcfgdyn:ProductInformation></prdcfgdyn:ProductConfigDyn>"), "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
