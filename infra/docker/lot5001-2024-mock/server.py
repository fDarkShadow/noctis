#!/usr/bin/env python3
"""openHAB CometVisu proxy (CVE-2024-42467), Froxlor login page (CVE-2024-34070) and the
Registrations for the Events Calendar readme (CVE-2024-7982).

LOT_PRODUCT: openhab | froxlor | rtec
LOT_MODE: vuln | patched | other (not the product) | echo (same page for every URL) |
          oob (openHAB on another internal port: only the callback proves it) |
          old (vulnerable older release: Froxlor 2.0, readme titled "for The Events Calendar")
"""
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "openhab")
MODE = os.environ.get("LOT_MODE", "patched")
VULN = MODE in ("vuln", "oob", "old")


def rest_root():
    return json.dumps({"version": "8", "locale": "en_US",
                       "runtimeInfo": {"version": "4.2.0" if VULN else "4.2.1"},
                       "links": [{"type": "cv/proxy", "url": "http://127.0.0.1:8080/rest/cv/proxy"}]})


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(200, "<title>It works</title>")
        if MODE == "echo":
            return self._send(200, rest_root(), "application/json")
        getattr(self, PRODUCT)(url)

    def openhab(self, url):
        if url.path == "/rest/":
            return self._send(200, rest_root(), "application/json")
        if url.path != "/rest/cv/proxy":
            return self._send(404, "")
        target = parse_qs(url.query).get("url", [""])[0]
        if not target:
            return self._send(400, "")
        if not VULN:
            return self._send(403, "")
        if target == "http://127.0.0.1:8080/rest/" and MODE == "vuln":
            return self._send(200, rest_root(), "application/json")
        if MODE == "oob" and target not in ("http://127.0.0.1:1/", "http://127.0.0.1:8080/rest/"):
            try:
                urllib.request.build_opener(urllib.request.ProxyHandler({})).open(target, timeout=5).read()
                return self._send(200, "")
            except OSError:
                pass
        return self._send(400, "{}", "application/json")

    def froxlor(self, url):
        if url.path != "/index.php":
            return self._send(404, "")
        script = "build/assets/app-9f7884c2.js" if VULN else "build/assets/app-67d6acee.js"
        if MODE == "old":
            script = "assets/js/main.js?id=2ac5495294e39b0c6e23d4f068a88263"
        self._send(200, '<html><head><script src="templates/Froxlor/%s" type="module"></script>'
                        '<title>Froxlor</title></head><body><img src="templates/Froxlor/assets/img/logo.png" '
                        'alt="Froxlor Server Management Panel"/></body></html>' % script)

    def rtec(self, url):
        if url.path != "/wp-content/plugins/registrations-for-the-events-calendar/readme.txt":
            return self._send(404, "")
        self._send(200, "=== Registrations for %s Events Calendar - Event Registration Plugin ===\n"
                        "Stable tag: %s\n" % ("The" if MODE == "old" else "the",
                                              "2.7.1" if MODE == "old" else "2.12.3" if VULN else "2.12.4"), "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
