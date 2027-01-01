#!/usr/bin/env python3
"""HP LaserJet Pro device management XML (CVE-2025-43018).

HPLJ_MODE: vuln (old M428 firmware), patched (fixed M428 firmware), othermodel (old firmware on a product that is not
listed) or catchall (a web page that names the product, without the device management XML).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HPLJ_MODE", "patched")
PRODUCT, REVISION = {
    "vuln": ("W1A30A", "CLRWTRXXXN002.2405A.00"),
    "patched": ("W1A30A", "CLRWTRXXXN002.2508A.00"),
    "othermodel": ("6GW99A", "CLRWTRXXXN002.2405A.00"),
}.get(MODE, ("W1A30A", "CLRWTRXXXN002.2405A.00"))

CONFIG = f"""<?xml version="1.0" encoding="UTF-8"?>
<prdcfgdyn2:ProductConfigDyn xmlns:dd="http://www.hp.com/schemas/imaging/con/dictionaries/1.0/" xmlns:prdcfgdyn2="http://www.hp.com/schemas/imaging/con/ledm/productconfigdyn/2009/03/16" xmlns:prdcfgdyn="http://www.hp.com/schemas/imaging/con/ledm/productconfigdyn/2007/11/05">
\t<dd:Version>
\t\t<dd:Revision>SVN-IPG-LEDM.783</dd:Revision>
\t</dd:Version>
\t<prdcfgdyn:ProductInformation>
\t\t<dd:Version>
\t\t\t<dd:Revision>{REVISION}</dd:Revision>
\t\t\t<dd:Date>2024-02-01</dd:Date>
\t\t</dd:Version>
\t\t<dd:MakeAndModel>HP LaserJet Pro MFP M428fdw</dd:MakeAndModel>
\t\t<dd:ProductNumber>{PRODUCT}</dd:ProductNumber>
\t</prdcfgdyn:ProductInformation>
</prdcfgdyn2:ProductConfigDyn>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if MODE == "catchall":
            return self._send(200, f"<html>ProductNumber>{PRODUCT}< Revision>{REVISION}<</html>", "text/html")
        if self.path != "/DevMgmt/ProductConfigDyn.xml":
            return self._send(404, "Not found", "text/plain")
        self._send(200, CONFIG, "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
