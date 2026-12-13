#!/usr/bin/env python3
"""D-Link DIR-645 parentalcontrols/bind.php deviceid reflected XSS mock (CVE-2013-7389).

DIR645_MODE:
  vuln     /parentalcontrols/bind.php prints the raw deviceid inside the OpenDNS page
  patched  deviceid is HTML-encoded
  echo     honeypot without the router markers: every path prints the raw query string
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DIR645_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query, keep_blank_values=True)
        dev = qs.get("deviceid", [""])[0]
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % dev)
            return
        if parts.path != "/parentalcontrols/bind.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE != "vuln":
            dev = html.escape(dev)
        self._send(200, "<html><head><title>D-LINK</title></head><body><h1>OpenDNS</h1>"
                        "<script>function overriteDeviceID(){}</script>"
                        '<input type="hidden" id="deviceid" value="%s"></body></html>' % dev)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
