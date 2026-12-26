#!/usr/bin/env python3
"""Mock for CVE-2024-10570, 10645, 10803, 10816 and 11067. LOT_PRODUCT picks the product, LOT_MODE the behaviour."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "cleantalk")
MODE = os.environ.get("LOT_MODE", "patched")
VULN = MODE != "patched"

READMES = {
    "cleantalk": ("security-malware-firewall", "=== Security & Malware scan by CleanTalk ===", "Contributors: glomberg", "2.145", "2.146"),
    "blogger": ("blogger-301-redirect", "=== Plugin Name ===", "Contributors: sudiptomahato", "2.5.3", "2.5.4"),
    "msp": ("fwdmsp", "=== MP3 Sticky Player ===", "Contributors: FWDesign", "7.9", "8.1"),
    "luna": ("lu-radioplayer", "=== LUNA Radio Player ===", "Contributors: sodahead", "6.24.01.24", "6.24.11.07"),
}
ASSETS = {
    "msp": ("fwdmsp/content/java/FWDMSP.js", "7.9", "8.1"),
    "luna": ("lu-radioplayer/js/luna.js", "6.24.01.24", "6.24.11.07"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT == "dlink" and MODE == "shop":
            return self._send(200, "<html><head><title>Shop</title></head><body><h2>D-Link DSL-6740C modem</h2>"
                                   "<form><input type=\"password\" name=pw></form></body></html>")
        if PRODUCT == "dlink":
            model = "DSL-6740C" if VULN else "DSL-7740C"
            return self._send(200, f"<html><head><title>D-Link</title></head><body>D-Link {model}<form>"
                                   "<input name=user><input type=\"password\" name=pw></form></body></html>")
        # catch-all server answering OK to everything
        if MODE == "allok":
            return self._send(200, "OK")
        slug, title, author, old, new = READMES[PRODUCT]
        if url.path == f"/wp-content/plugins/{slug}/readme.txt":
            if MODE in ("assetonly", "eight", "nocore"):
                return self._send(404, "Not found")
            return self._send(200, f"{title}\n{author}\nStable tag: {old if VULN else new}\n", "text/plain")
        query = parse_qs(url.query)
        if PRODUCT == "cleantalk" and "spbc_remote_call_action" in query and MODE == "vuln":
            if self.headers.get("X-Gt-Viewer-Ip") == "144.76.150.146" and self.headers.get("X-Gt-Clientip"):
                return self._send(200, "OK")
        if PRODUCT == "blogger" and "br" in query:
            m = re.search(r"sleep\((\d+)\)", query["br"][0])
            # "slowall": a server slow on every request, "version": advanced search off
            if MODE == "slowall":
                time.sleep(6)
            elif MODE == "vuln" and m:
                time.sleep(min(int(m.group(1)), 10))
            return self._send(301, "", headers=[("Location", "/")])
        # hardened site: no WordPress version shown, plugin asset carrying the core version
        if MODE == "nocore":
            return self._send(200 if url.path == "/" else 404,
                              "<script src=\"/wp-includes/js/jquery/jquery.min.js?ver=3.7.1\"></script>"
                              f"<script src=\"/wp-content/plugins/{ASSETS[PRODUCT][0]}?ver=6.6.2\"></script>")
        if url.path == "/" and PRODUCT in ASSETS:
            path, vold, vnew = ASSETS[PRODUCT]
            ver = "8.0" if MODE == "eight" else vold if VULN else vnew
            return self._send(200, "<html><head><meta name=\"generator\" content=\"WordPress 6.6\">"
                                   "<script src=\"/wp-includes/js/wp-emoji-release.min.js?ver=6.6\"></script>"
                                   f"<script src=\"/wp-content/plugins/{path}?ver={ver}\"></script></head></html>")
        return self._send(200 if url.path == "/" else 404, "<html>home</html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
