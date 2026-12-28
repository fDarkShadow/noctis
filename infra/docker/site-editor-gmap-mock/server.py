#!/usr/bin/env python3
"""Site Editor Google Map 1.0.1 custom map page (CVE-2025-23466).

SED_GMAP_MODE=vuln prints api_key verbatim into the script src, as the plugin does; "patched" escapes it.
PREFIX puts the site under a directory. OTHER=1 is an unrelated page that echoes the parameter the same way.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SED_GMAP_MODE", "patched") == "vuln"
PREFIX = os.environ.get("PREFIX", "")
OTHER = os.environ.get("OTHER", "") == "1"
PATH = PREFIX + "/wp-content/plugins/site-editor-google-map/modules/google-map/sed-gmap-custom.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != PATH:
            return self._send(404, "Not found", "text/plain")
        key = parse_qs(url.query).get("api_key", [""])[0]
        if not VULN:
            key = html.escape(key)
        title = "Another Map" if OTHER else "Custom Google Map"
        self._send(200, f"""<!DOCTYPE HTML>
<html>
<head>
<title>{title}</title>
  <script type="text/javascript" src="http://maps.google.com/maps/api/js?key={key}"></script>
</head>
<body><div class="sed-gmap" style="width:100%;height:px;"></div></body>
</html>
""")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
