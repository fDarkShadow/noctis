#!/usr/bin/env python3
# EC-CUBE 3 storefront under /html and its /_fragment signature check (Symfony UriSigner).
# vuln: Silex default key md5(<root>/vendor/...); patched: random key; old: vulnerable 3.0.5 storefront (no ?v= on assets).
import os
import base64
import hashlib
import hmac
import secrets
import ssl
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("ECCUBE_MODE", "patched")

ROOT = "/var/www/app"
KEY = hashlib.md5((ROOT + "/vendor/silex/silex/src/Silex/Provider").encode()).hexdigest()
if MODE not in ("vuln", "old"):
    KEY = secrets.token_hex(32)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        page = '<html><head><title>EC-CUBE SHOP</title><link rel="stylesheet" href="/template/default/css/style.css?v=3.0.18"></head><body>%s</body></html>'
        if MODE == "old":
            page = page.replace("?v=3.0.18", "").replace("</head>", '<script src="/template/default/js/eccube.js"></script></head>')
        if MODE == "other":
            self._send(404, "Not found")
        elif path == "/html/":
            self._send(200, page % "shop", "text/html")
        elif path in ("/html/_fragment", "/html/index.php/_fragment"):
            scheme = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
            url = "%s://%s%s" % (scheme, self.headers["Host"], path)
            mac = hmac.new(KEY.encode(), url.encode(), hashlib.sha256).digest()
            sent = urllib.parse.parse_qs(query).get("_hash", [""])[0]
            if sent == base64.b64encode(mac).decode():
                self._send(404, page % "page not found", "text/html")
            else:
                self._send(403, page % "forbidden", "text/html")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
