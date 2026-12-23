#!/usr/bin/env python3
"""Mock of 202CMS and three Netartmedia scripts (CVE-2019-25534, -25536, -25538, -25539, -25543).

LOT679_MODE: vuln, patched (values are bound, no delay), slow (every POST is slow whatever it says),
other (an unrelated site with the same injectable behaviour). LOT679_PRODUCT: cms, agency, car, portal."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT679_MODE", "patched")
PRODUCT = os.environ.get("LOT679_PRODUCT", "cms")
# product: (home page, injectable POST field)
PRODUCTS = {
    "cms": ('<input name="log_user"><footer>Powered by 202CMS. Coded by Konrad.</footer>', "log_user"),
    "agency": ('<form><input name="mod" value="search"><select name="listing_type"></select>'
               '<select name="zip_radius"></select></form>', "features[]"),
    "car": ('<form><input name="mod" value="search"><select name="car_make"></select>'
            '<select name="car_model"></select></form>', "features[]"),
    "portal": ('<title>Real Estate Portal</title><a href="index.php?page=en_Contact">Contact</a>', "page"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlsplit(self.path).path != "/index.php":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "<html><title>Another site</title></html>")
        self._send(200, "<html>%s</html>" % PRODUCTS[PRODUCT][0])

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        if urlsplit(self.path).path != "/index.php":
            return self._send(404, "Not found")
        value = form.get(PRODUCTS[PRODUCT][1], [""])[0]
        sleep = re.search(r"sleep\((\d)\)", value, re.I)
        if MODE == "slow":
            time.sleep(4)
        elif MODE in ("vuln", "other") and sleep:
            time.sleep(int(sleep.group(1)))
        self._send(200, "<html>%s</html>" % PRODUCTS[PRODUCT][0])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
