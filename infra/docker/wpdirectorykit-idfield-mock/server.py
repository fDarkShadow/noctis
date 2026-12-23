#!/usr/bin/env python3
# WP Directory Kit range slider idfield override (CVE-2026-109197), shaped on 1.5.9 / 1.6.1.
# WDKI_MODE: vuln, nodelay (override without database delay), patched (1.6.1), noslider
# (affected version, no slider on the site), echo (reflects the body), other.
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("WDKI_MODE", "patched")
SLIDER = ('<div class="wdk-field wdk-col wdk-slider-range-col wdk_search_field_%s   SLIDER_RANGE  \n'
          '    wdk_field_id_%s">\n</div>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, posted):
        if self.path == "/":
            return self._send(200, '<html><body><a href="/find/">Find</a></body></html>')
        if self.path != "/find/" or MODE in ("noslider", "other"):
            return self._send(404, "Not found")
        if MODE == "echo" and posted:
            return self._send(200, SLIDER % ("7", "7") + posted)
        field = "7"
        value = parse_qs(posted).get("idfield", [""])[0]
        if value and MODE in ("vuln", "nodelay"):
            field = value
            sleep = re.search(r"\(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)a\)", value)
            if sleep and MODE == "vuln":
                time.sleep(int(sleep.group(1)))
        self._send(200, "<html><body>" + SLIDER % (field, field) + "</body></html>")

    def do_GET(self):
        if self.path == "/wp-content/plugins/wpdirectorykit/README.txt" and MODE != "other":
            version = "1.6.1" if MODE in ("patched", "echo") else "1.5.9"
            return self._send(200, "=== WP Directory Kit ===\nStable tag: %s\n" % version, "text/plain")
        self._page("")

    def do_POST(self):
        self._page(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
