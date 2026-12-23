#!/usr/bin/env python3
# Mock of the Web Ofisi search endpoints (Exploit-DB 47140, 47142, 47143, 45897).
# WO_TARGET: the CVE whose endpoint is served.
# WO_MODE: vuln (a SLEEP that closes the quoting of the parameter runs when its condition is true) |
#          patched (parameter bound, nothing runs) | laggy (slow on any SLEEP text) |
#          other (another vendor with the same flaw).
# WO_PARAM: restrict the injection to one parameter.
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WO_MODE", "patched")
ONLY = os.environ.get("WO_PARAM", "")
# path, method, injectable parameters, text that closes the original quoting
TARGETS = {
    "CVE-2019-25460": ("/arama", "GET", ["q"], "0'XOR("),
    "CVE-2019-25461": ("/ajax/productsFilterSearch", "POST", ["q"], "0'XOR("),
    "CVE-2019-25459": ("/emlak-ara.html", "GET", ["emlak_durumu", "emlak_tipi", "il", "ilce", "kelime", "semt"], "0'XOR("),
    "CVE-2019-25458": ("/firmalar.html", "GET", ["il", "kat", "kelime"], "0'XOR("),
    "CVE-2018-25210": ("/arama.html", "GET", ["urun"], 'test") XOR ('),
}
PATH, METHOD, PARAMS, PREFIX = TARGETS[os.environ.get("WO_TARGET", "CVE-2019-25460")]
PAGE = b"<!DOCTYPE html><html><head><title>Arama</title></head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, method, raw):
        params = parse_qs(raw, keep_blank_values=True)
        path = urlsplit(self.path).path
        if path == "/":
            owner = b"Another Studio" if MODE == "other" else b'<a href="https://www.web-ofisi.com">Web Ofisi</a>'
            self._send(200, b"<html><body><footer>%s</footer></body></html>" % owner)
            return
        if method != METHOD or path != PATH:
            self._send(404, b"Not found")
            return
        for name in PARAMS:
            value = params.get(name, [""])[0]
            if ONLY and name != ONLY:
                continue
            tail = ' AND ("a"="a' if PREFIX.startswith("test") else "XOR'Z"
            runs = value == PREFIX + "SELECT*FROM(SELECT(SLEEP(IF(1=1,4,0))))a)" + tail
            if (MODE in ("vuln", "other") and runs) or (MODE == "laggy" and "SLEEP(" in value):
                time.sleep(4)
                break
        self._send(200, PAGE)

    def do_GET(self):
        self._handle("GET", urlsplit(self.path).query)

    def do_POST(self):
        self._handle("POST", self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
