#!/usr/bin/env python3
"""OrdaSoft Joomla listing components; error page and manifest shaped like a real Joomla 5 install.

ORDASOFT_PRODUCT: rem | vm | bl. ORDASOFT_MODE: vuln | patched | version (old manifest, injection not reachable) |
echo (reflects the request, must stay clean).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("ORDASOFT_MODE", "patched")
KEY = os.environ.get("ORDASOFT_PRODUCT", "rem")
PRODUCTS = {
    "rem": ("com_realestatemanager", "realestatemanager", "Real Estate Manager", "all_houses", "order_field", "6.7.8", "6.7.9"),
    "vm": ("com_vehiclemanager", "vehiclemanager", "Vehicle Manager", "all_vehicle", "order_field", "6.5.7", "6.5.8"),
    "bl": ("com_booklibrary", "booklibrary", "Book Library", "books", "field", "6.4.5", "6.4.6"),
}
COMP, SHORT, NAME, TASK, PARAM, OLD, FIXED = PRODUCTS[KEY]
SESSION = "8c1c50785f3d0576fc5a31a76b9d91cc=582fc2a7ea002a13bd74f219eccf30c0"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", cookie=False):
        body = body.encode()
        self.send_response(code)
        if cookie:
            self.send_header("Set-Cookie", SESSION + "; path=/; HttpOnly")
            self.send_header("Set-Cookie", "lb=node1; path=/")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/administrator/components/%s/%s.xml" % (COMP, SHORT):
            version = FIXED if MODE in ("patched", "echo") else OLD
            return self._send(200, '<?xml version="1.0"?><extension type="component"><name>%s</name>'
                                   "<authorUrl>https://ordasoft.com</authorUrl><version>%s Free</version></extension>"
                              % (NAME, version), "application/xml")
        return self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = parse_qs(data)
        if self.path != "/index.php" or form.get("option") != [COMP] or form.get("task") != [TASK]:
            return self._send(404, "Not found")
        page = '<title>%s</title><form action="/index.php?option=%s"></form>' % (NAME, COMP)
        value = form.get(PARAM, [""])[0]
        if MODE == "echo":
            return self._send(200, page + data + " XPATH syntax error: " + value, cookie=True)
        if not value or SESSION not in self.headers.get("Cookie", ""):
            return self._send(200, page, cookie=True)
        m = re.match(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+),0x7e\)\)$", value)
        if MODE == "vuln" and m:
            product = int(m.group(1)) * int(m.group(2))
            return self._send(500, "<title>Error: 1105</title><p>XPATH syntax error: &#039;~%d~&#039;</p>" % product)
        return self._send(200, page)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
