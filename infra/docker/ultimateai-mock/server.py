#!/usr/bin/env python3
"""UltimateAI version sources: vuln (2.8.3), patched (2.8.4), assets only, libraries only, one asset, trunk readme, other plugin."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("ULTIMATEAI_MODE", "patched")
BASE = os.environ.get("ULTIMATEAI_BASE", "")
DIR = BASE + "/wp-content/plugins/Ultimate_AI"
VERSION = "2.8.4" if MODE == "patched" else "2.8.3"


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

    def do_GET(self):
        if self.path == DIR + "/readme.txt" and MODE not in ("assets", "libs", "single"):
            title = "Contact Form" if MODE == "other" else "UltimateAI"
            tag = "trunk" if MODE == "trunk" else VERSION
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, tag), "text/plain")
        if self.path == BASE + "/" and MODE != "other":
            own = "" if MODE == "libs" else "<link href='%s/assets/css/style.css?ver=%s'>" % (DIR, VERSION)
            if own and MODE != "single":
                own += "<script src='%s/assets/js/main.js?ver=%s'></script>" % (DIR, VERSION)
            return self._send(200, "<script src='%s/assets/js/swiper.min.js?ver=2.1.0'></script>%s" % (DIR, own))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
