#!/usr/bin/env python3
"""Newsletters public offsite subscribe form (markup copied from a 4.11 / 4.13 run).

NLC_MODE:    vuln (4.11: serialized consent value is unserialized) | patched (4.13)
NLC_VARIANT: "" | noform (form unavailable, readme only) | checked (box ticked by default) | other (readme of another plugin) |
             stale (patched form, old readme)
NLC_PREFIX:  WordPress sub-directory
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("NLC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("NLC_VARIANT", "")
PREFIX = os.environ.get("NLC_PREFIX", "")
VERSION = "4.11" if VULN or VARIANT == "stale" else "4.13"
NAME = "Other Plugin" if VARIANT == "other" else "Newsletters"
BOX = '<input class="wpmlcheckbox" tabindex="92" type="checkbox" %s name="consent[]" value="1" />'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == PREFIX + "/wp-content/plugins/newsletters-lite/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (NAME, VERSION), "text/plain")
        if url.path == PREFIX + "/" and query.get("wpmlmethod") == ["offsite"] and VARIANT not in ("noform", "other"):
            consent = query.get("consent", [""])[0]
            ticked = VARIANT == "checked" or (VULN and consent == "a:1:{i:0;b:1;}")
            return self._send(200, '<div id="newsletters-consent-holder">%s</div>' % (BOX % ('checked="checked"' if ticked else "")))
        if url.path == PREFIX + "/":
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
