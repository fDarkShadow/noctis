#!/usr/bin/env python3
"""ProPhoenix Law RMS, ORDAT FOSS-Online, GP Premium and Header Footer Code Manager Pro mock.

PRODUCT    phoenix-notes | phoenix-error | ordat | gp | hfcm
MOCK_MODE  absent (another application) | subdir | loginwall | echo | noreadme | readmeonly | libraries | lagging
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("NOCTIS_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", location=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        enc = (lambda s: s) if VULN else html.escape
        if MODE == "absent":
            if path == "/":
                return self._send(200, "<title>Another site</title>")
            return self._send(404, "Not found")
        if PRODUCT.startswith("phoenix"):
            return self.phoenix(path, q, enc)
        if PRODUCT == "ordat":
            return self.ordat(path, q, enc)
        if PRODUCT == "gp" and MODE == "rootlinks":
            if path == "/":
                return self._send(200, f'<link href="/wordpress/wp-content/plugins/gp-premium/menu-plus/functions/css/offside.min.css?ver=2.4.0">')
            if path == "/wordpress/wp-content/plugins/gp-premium/readme.txt":
                return self._send(200, f"=== GP Premium ===\nStable tag: {'2.4.0' if VULN else '2.4.1'}\n", "text/plain")
            return self._send(404, "Not found")
        if MODE == "subdir":
            if not path.startswith("/wordpress/"):
                return self._send(404, "Not found")
            path = path[len("/wordpress"):]
        if PRODUCT == "gp":
            return self.gp(path)
        return self.hfcm(path)

    def phoenix(self, path, q, enc):
        base = "/LawRMS" if MODE == "subdir" else ""
        if path == "/":
            return self._send(302, location=base + "/login.aspx")
        if path == base + "/login.aspx":
            return self._send(200, '<form><input type="hidden" name="usrLogin$hdnPFID" value=""/></form>')
        page = "/Notes.aspx" if PRODUCT == "phoenix-notes" else "/errorHandler.aspx"
        if path != base + page:
            return self._send(404, "Not found")
        if MODE == "loginwall":
            return self._send(302, location=base + "/login.aspx")
        fields = "".join(f"<span>{enc(v)}</span>" for k, v in q.items() if k != "PageTitle")
        return self._send(200, f"<title>{enc(q.get('PageTitle', ''))}</title>{fields}")

    def ordat(self, path, q, enc):
        if MODE == "echo":
            return self._send(200, f'<input value="{q.get("inputUser", "")}">')
        if path != "/oronline/st/Anmelden.jsp":
            return self._send(404, "Not found")
        return self._send(200, f'<form><input type="text" name="inputUser" value="{enc(q.get("inputUser", ""))}"/></form>')

    def gp(self, path):
        version = "2.4.0" if VULN else "2.4.1"
        base = "/wp-content/plugins/gp-premium"
        if path == "/":
            links = f'<link href="{base}/assets/magnific-popup.min.css?ver=1.1.0"><script src="{base}/js/infinite-scroll.pkgd.min.js?ver=2.1.0"></script>'
            if MODE not in ("libraries", "readmeonly"):
                links += f'<link href="{base}/menu-plus/functions/css/offside.min.css?ver={version}">'
            return self._send(200, links)
        if path == base + "/readme.txt" and MODE not in ("noreadme", "libraries"):
            return self._send(200, f"=== GP Premium ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} =\n* Fix.\n", "text/plain")
        return self._send(404, "Not found")

    def hfcm(self, path):
        version = "1.0.16" if VULN else "1.0.17"
        tag = "1.0.16" if MODE == "lagging" else version
        if path == "/wp-content/plugins/99robots-header-footer-code-manager-pro/readme.txt":
            return self._send(200, f"=== Header Footer Code Manager Pro ===\nStable tag: {tag}\n\n== Changelog ==\n\n= {version} =\n* Fix.\n", "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
