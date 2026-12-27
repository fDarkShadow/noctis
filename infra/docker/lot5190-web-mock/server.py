#!/usr/bin/env python3
"""Mock of lot 5190: Bagisto search page, Retool image proxy, Afterlogic WebMail login page.

L_PRODUCT  bagisto, retool, afterlogic or other
L_MODE     vuln or patched
L_VERSION  afterlogic only: version written in the page comment
L_VARIANT  "" default; "pro" (afterlogic: an edition with Files); "echo" (bagisto: a shop heading that echoes the query under v-pre)
L_PREFIX   directory the product lives under
L_CSP      retool only: policy sent with the image
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("L_PRODUCT", "other")
VULN = os.environ.get("L_MODE", "patched") == "vuln"
VARIANT = os.environ.get("L_VARIANT", "")
PROBE = "https://noctis-scanner.dev/assets/images/noctis-probe.svg"
SVG = '<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"><title>noctis-image-proxy-probe</title></svg>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        prefix = os.environ.get("L_PREFIX", "")
        if prefix:
            if not url.path.startswith(prefix):
                return self._send(404, "Not found")
            url = url._replace(path=url.path[len(prefix):])
        if PRODUCT == "bagisto" and url.path == "/search":
            q = html.escape(parse_qs(url.query).get("query", [""])[0])
            if VARIANT == "echo":
                return self._send(200, '<html><link href="/themes/shop/a.css"><div id="app"><h1 v-pre>%s</h1></div></html>' % q)
            title = "Search results for : " + q
            heading = ('<h1 class="text-2xl">\n    %s\n</h1>' % title if VULN
                       else '<h1\n    class="text-2xl"\n    v-text="\'%s\'"\n>\n</h1>' % title)
            return self._send(200, '<html><head><title>%s</title>'
                              '<link href="/themes/shop/default/build/assets/app.css"></head>'
                              '<body><div id="app">%s</div></body></html>' % (title, heading))
        if PRODUCT == "retool":
            if url.path == "/auth/login":
                return self._send(200, "<html><head><title>Retool</title></head></html>")
            if url.path == "/api/imageProxy" and parse_qs(url.query).get("url") == [PROBE]:
                policy = os.environ.get("L_CSP", "" if VULN else "default-src 'none';")
                csp = [("Content-Security-Policy", policy)] if policy else []
                return self._send(200, SVG, "image/svg+xml", csp)
        if PRODUCT == "afterlogic" and url.path == "/":
            extra = '<script id="FilesWebclient_ItemsView" type="text/html"></script>' if VARIANT == "pro" else ""
            return self._send(200, '<html><body><div id="auroraContent"></div>%s'
                              '<script>window.auroraAppData={};</script>\n<!-- %s -->\n</body></html>'
                              % (extra, os.environ.get("L_VERSION", "9.8.8.build8-build-o3")))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
