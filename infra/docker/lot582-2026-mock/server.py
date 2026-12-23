#!/usr/bin/env python3
"""Mock for OpenL Studio (CVE-2026-147792), Lakasir (CVE-2026-149105) and a Spiral app (CVE-2026-77402).

PRODUCT: openl | lakasir | spiral. MODE: vuln | patched. VARIANT adjusts behaviour per product.
"""
import io
import os
import random
import re
import time
import zipfile
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "openl")
VULN = os.environ.get("MODE") == "vuln"
VARIANT = os.environ.get("VARIANT", "")
SESSIONS = set()


def wait_seconds(data):
    """Seconds the Constants expressions of the uploaded workbooks wait."""
    total = 0.0
    for m in re.finditer(rb"PK\x03\x04", data):
        try:
            z = zipfile.ZipFile(io.BytesIO(data[m.start():data.find(b"\r\n------", m.start())]))
            sheet = z.read("xl/worksheets/sheet1.xml").decode()
        except Exception:
            continue
        for n, unit in re.findall(r"tryAcquire\((\d+), java\.util\.concurrent\.TimeUnit\.(\w+)\)", sheet):
            total += int(n) / (1000 if unit == "MILLISECONDS" else 1)
    return min(total, 10)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        path = urlsplit(self.path).path
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if PRODUCT == "openl" and path == "/web/public/compare/xls" and VULN:
            if VARIANT != "noexec":
                time.sleep(wait_seconds(data))
            return self._send(303, headers=[("Location", "/faces/pages/public/showDiff.xhtml?id=1")])
        self._send(405 if PRODUCT == "openl" else 404, "Not found")

    def do_GET(self):
        path = urlsplit(self.path).path
        getattr(self, "get_" + PRODUCT)(path)

    def get_openl(self, path):
        if path == "/rest/public/info/openl.json":
            version = "6.4.0" if VULN else "7.0.0"
            return self._send(200, '{"openl.site":"https://openl-tablets.org","openl.version":"%s"}' % version,
                              "application/json")
        self._send(404, "Not found")

    def get_lakasir(self, path):
        if VARIANT == "broken" and path != "/member/login":  # every route fails, control included
            return self._send(500, "Server Error")
        if path == "/member/login":
            name = "Other shop" if VARIANT == "other" else "Lakasir"
            return self._send(200, '<html><head><meta name="application-name" content="%s"></head></html>' % name)
        if re.fullmatch(r"/member/(selling|product|cashier|purchasing)-report/generate", path):
            if not VULN:
                return self._send(302, headers=[("Location", "/member/login")])
            if VARIANT == "pdf":
                return self._send(200, b"%PDF-1.7\n%%EOF\n", "application/pdf")
            return self._send(500, "<title>Server Error</title>")
        self._send(404, "Not found")

    def get_spiral(self, path):
        cookie = SimpleCookie(self.headers.get("Cookie", "")).get("sid")
        sid = cookie.value if cookie else None
        valid = sid is not None and re.fullmatch(r"[-,a-zA-Z0-9]{1,128}", sid)
        headers = []
        if VARIANT == "nosession":
            pass
        elif VARIANT == "alwayscookie" or not (sid and sid in SESSIONS and (VULN or valid)):
            if VULN and sid:
                SESSIONS.add(sid)
            new = "%026x" % random.getrandbits(104)
            SESSIONS.add(new)
            headers.append(("Set-Cookie", "sid=%s; Path=/; HttpOnly" % new))
        self._send(200, "ok", headers=headers)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
