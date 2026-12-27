#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: front page loads 1.3.2 assets. readme: no asset, only the readme changelog (vulnerable).
# patched: assets and readme of a later release. absent: WordPress without the plugin.
MODE = os.environ.get("P4P_MODE", "patched")
VERSION = "1.3.3" if MODE == "patched" else "1.3.2"

README = """=== Popup4Phone ===
Contributors: ivanweb
Stable tag: trunk

== Description ==

Popup form collecting phone numbers.

== Changelog ==

= %s =
* minor security improvements

= 1.3.1 =
* tested for compatibility with last WordPress version
""" % VERSION

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            assets = ""
            if MODE in ("vuln", "patched"):
                base = "/wp-content/plugins/popup4phone"
                assets = ("<link rel='stylesheet' href='%s/css/popup4phone.css?ver=%s' />"
                          "<script src='%s/js/popup4phone.js?ver=%s'></script>") % (base, VERSION, base, VERSION)
            self._send(200, "<html><head>%s</head><body>Blog</body></html>" % assets)
        elif path == "/wp-content/plugins/popup4phone/readme.txt" and MODE != "absent":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
